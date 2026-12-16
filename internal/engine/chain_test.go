package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"netro/internal/config"
	"netro/internal/inbound"
	"netro/internal/logx"
	"netro/internal/xray"
)

// node is a proxy on this machine (SOCKS5 and HTTP on one port) that notes
// where it was asked to connect.
type node struct {
	profile config.Profile
	mu      sync.Mutex
	asked   []string
}

func (n *node) seen() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.asked...)
}

func newNode(t *testing.T, id string, kind config.ProxyType) *node {
	t.Helper()
	n := &node{}
	server, err := inbound.Listen("127.0.0.1:0", func(ctx context.Context, network, address string) (net.Conn, error) {
		n.mu.Lock()
		n.asked = append(n.asked, address)
		n.mu.Unlock()
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	n.profile = config.Profile{ID: id, Name: id, Type: kind, Host: "127.0.0.1", Port: server.Addr().(*net.TCPAddr).Port}
	return n
}

func address(p config.Profile) string { return fmt.Sprintf("%s:%d", p.Host, p.Port) }

// fetch asks for one page through w and returns its body.
func fetch(t *testing.T, w *way, target string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	conn, err := w.dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		t.Fatalf("through the chain: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target)
	reply, _ := io.ReadAll(conn)
	_, body, _ := strings.Cut(string(reply), "\r\n\r\n")
	return body
}

// Each server of a chain must be asked for the next one, and only the last
// for the destination.
func TestChainGoesNodeByNode(t *testing.T) {
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "reached") }))
	defer web.Close()
	target := strings.TrimPrefix(web.URL, "http://")

	a, b, c := newNode(t, "a", config.ProxySOCKS5), newNode(t, "b", config.ProxyHTTP), newNode(t, "c", config.ProxySOCKS5)
	hops := []config.Profile{a.profile, b.profile, c.profile}
	e := New(logx.New(50), t.TempDir())
	w, err := e.open(hops, "", nil, nil, func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	defer w.close()

	if body := fetch(t, w, target); body != "reached" {
		t.Fatalf("through the chain came %q", body)
	}
	for _, check := range []struct {
		node *node
		want string
	}{{a, address(b.profile)}, {b, address(c.profile)}, {c, target}} {
		if seen := check.node.seen(); len(seen) != 1 || seen[0] != check.want {
			t.Errorf("node %s was asked for %v, want only %s", check.node.profile.ID, seen, check.want)
		}
	}
	if w.dialer.SupportsUDP() {
		t.Error("a chain claims to carry UDP")
	}
	if _, err := w.dialer.ListenPacket(context.Background()); err == nil {
		t.Error("a chain opened a UDP association")
	}

	// One server alone is no chain: it keeps what it can do.
	single, err := e.open(hops[:1], "", nil, nil, func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	defer single.close()
	if !single.dialer.SupportsUDP() {
		t.Error("a single SOCKS5 server lost its UDP")
	}

	// The latency test goes the same way.
	chain := config.Profile{ID: "x", Name: "x", Type: config.ProxyChain, Chain: []string{"a", "b", "c"}}
	if _, err := hopsOf(chain, hops[:1]); err == nil {
		t.Error("a chain of one server was accepted")
	}
	if _, err := hopsOf(chain, []config.Profile{a.profile, chain}); err == nil {
		t.Error("a chain inside a chain was accepted")
	}
	// (To a host that is not there: what matters is that node c is asked.)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = e.Probe(ctx, chain, hops)
	if seen := c.seen(); len(seen) != 2 || seen[1] != "www.gstatic.com:80" {
		t.Errorf("the latency test asked the last node for %v", seen)
	}
}

// With a real core: a server of type "xray" in the middle of a chain must
// connect through the server before it, and the one after it through the
// core. Everything stays on this machine. Opt-in, because it needs the core:
//
//	NETRO_TEST_XRAY_CORE=path/to/folder go test -run TestChainThroughXray -v ./internal/engine
func TestChainThroughXray(t *testing.T) {
	core := os.Getenv("NETRO_TEST_XRAY_CORE")
	if core == "" {
		t.Skip("set NETRO_TEST_XRAY_CORE to a folder holding the Xray core to run")
	}
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "reached") }))
	defer web.Close()
	target := strings.TrimPrefix(web.URL, "http://")

	log := logx.New(200)
	e := New(log, t.TempDir())
	binary, err := os.ReadFile(xray.Binary(core))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(e.XrayDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(xray.Binary(e.XrayDir()), binary, 0o755); err != nil {
		t.Fatal(err)
	}

	// a (plain) -> x (core, whose own server is the plain node b) -> c (plain) -> target
	a, b, c := newNode(t, "a", config.ProxySOCKS5), newNode(t, "b", config.ProxySOCKS5), newNode(t, "c", config.ProxyHTTP)
	outbound, _ := json.Marshal(map[string]any{"protocol": "socks", "settings": map[string]any{
		"servers": []any{map[string]any{"address": "127.0.0.1", "port": b.profile.Port}}}})
	x := config.Profile{ID: "x", Name: "x", Type: config.ProxyXray, Xray: string(outbound)}
	w, err := e.open([]config.Profile{a.profile, x, c.profile}, "", nil, nil, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer w.close()
	if body := fetch(t, w, target); body != "reached" {
		t.Fatalf("through the chain came %q", body)
	}
	for _, check := range []struct {
		node *node
		want string
	}{{a, address(b.profile)}, {b, address(c.profile)}, {c, target}} {
		if seen := check.node.seen(); len(seen) != 1 || seen[0] != check.want {
			t.Errorf("node %s was asked for %v, want only %s", check.node.profile.ID, seen, check.want)
		}
	}

	// A server that needs UDP cannot come after another.
	hy := config.Profile{ID: "h", Name: "h", Type: config.ProxyXray, Xray: "hysteria2://pw@198.51.100.1:443"}
	if _, err := e.open([]config.Profile{a.profile, hy}, "", nil, nil, t.Logf); err == nil || !strings.Contains(err.Error(), "first node") {
		t.Errorf("hysteria2 as second node: %v", err)
	}
}
