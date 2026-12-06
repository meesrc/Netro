package engine

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"netro/internal/config"
	"netro/internal/logx"
	"netro/internal/xray"
)

// meter counts what a client puts into and gets out of its tunnel.
type meter struct {
	net.Conn
	sent, received *atomic.Uint64
}

func (m meter) Read(p []byte) (int, error) {
	n, err := m.Conn.Read(p)
	m.received.Add(uint64(n))
	return n, err
}

func (m meter) Write(p []byte) (int, error) {
	n, err := m.Conn.Write(p)
	m.sent.Add(uint64(n))
	return n, err
}

// TestLiveCounters compares the traffic counters with what a client really
// sent and received, through a real server. It is opt-in because it needs
// one and, for its duration, points the system proxy at itself:
//
//	NETRO_TEST_LIVE=path/to/data/config.json go test -run TestLiveCounters -v ./internal/engine
//
// The active server of that file is used; everything is sent through it.
//
// With NETRO_TEST_TUN=1 as well, the session is a TUN one and the client
// connects as any program would. That needs administrator rights and takes
// over the default route for about a minute: not from a remote session that
// reaches this machine through its gateway. Whatever else the machine sends
// in that minute is counted too, so there the counters may only be higher.
// A TUN session also carries UDP, which is tried with a few time queries.
//
// With NETRO_TEST_DIRECT=1 nothing goes through the server: the rules
// connect everything directly, and it is that traffic which is counted.
//
// With NETRO_TEST_XRAY_CORE set to a folder that holds the Xray core, the
// server is used as one of type "xray": the core is started in front of it
// (with a SOCKS outbound to the server) and everything goes through both.
//
// With NETRO_TEST_CHAIN=1 the server is the second node of a chain of two;
// the first is a proxy started on this machine, which must then be the only
// one to connect to the server.
func TestLiveCounters(t *testing.T) {
	path := os.Getenv("NETRO_TEST_LIVE")
	if path == "" {
		t.Skip("set NETRO_TEST_LIVE to a config.json to run")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cfg config.Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	profile := cfg.Find(cfg.ActiveID)
	if profile == nil {
		t.Fatal("the config has no active server")
	}

	settings := config.Default().Settings
	settings.MixedPort = 17893
	tun := os.Getenv("NETRO_TEST_TUN") != ""
	if tun {
		settings.Mode = config.ModeTun
	}
	state := t.TempDir()
	log := logx.New(200)
	e := New(log, state)
	if core := os.Getenv("NETRO_TEST_XRAY_CORE"); core != "" {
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
		server, _ := json.Marshal(map[string]any{"protocol": "socks", "settings": map[string]any{
			"servers": []any{map[string]any{"address": profile.Host, "port": profile.Port}}}})
		profile = &config.Profile{ID: "x", Name: "through xray", Type: config.ProxyXray, Xray: string(server)}
		if d, err := e.Probe(context.Background(), *profile, nil); err != nil {
			t.Errorf("latency test before connecting: %v", err)
		} else {
			t.Logf("latency test before connecting (a core of its own): %v", d.Round(time.Millisecond))
		}
	}
	var hops []config.Profile
	if os.Getenv("NETRO_TEST_CHAIN") != "" {
		local := newNode(t, "first", config.ProxySOCKS5)
		second := *profile
		second.ID = "second"
		hops = []config.Profile{local.profile, second}
		defer func() {
			wrong := 0
			seen := local.seen()
			for _, asked := range seen {
				if asked != address(second) {
					wrong++
				}
			}
			// One: the latency test below through node 1 alone.
			if wrong != 1 {
				t.Errorf("node 1 was asked for something other than node 2 %d times: %v", wrong, seen)
			}
			t.Logf("node 1 carried %d connections to node 2", len(seen)-wrong)
		}()
		profile = &config.Profile{ID: "c", Name: "chain", Type: config.ProxyChain, Chain: []string{"first", "second"}}
		for name, through := range map[string][]config.Profile{"node 1 alone": hops[:1], "both nodes": hops} {
			p := *profile
			if len(through) == 1 {
				p = through[0]
			}
			if d, err := e.Probe(context.Background(), p, through); err != nil {
				t.Errorf("latency test through %s: %v", name, err)
			} else {
				t.Logf("latency test through %s: %v", name, d.Round(time.Millisecond))
			}
		}
	}
	var rules config.RuleSet // the zero value proxies everything
	if os.Getenv("NETRO_TEST_DIRECT") != "" {
		rules = config.RuleSet{Name: "all direct", Default: config.ActionDirect}
	}
	if err := e.Start(Options{Profile: *profile, Hops: hops, Settings: settings, Rules: rules}); err != nil {
		t.Fatal(err)
	}
	defer func() {
		e.Stop()
		for _, entry := range log.Entries() {
			if strings.Contains(entry.Message, "xray") {
				t.Logf("  log: %s", entry.Message)
			}
		}
	}()
	if profile.Type == config.ProxyXray {
		if d, err := e.Probe(context.Background(), *profile, nil); err != nil {
			t.Errorf("latency test while connected: %v", err)
		} else {
			t.Logf("latency test while connected (the session's core): %v", d.Round(time.Millisecond))
		}
	}
	proxy := fmt.Sprintf("127.0.0.1:%d", settings.MixedPort)

	var sent, received atomic.Uint64
	// fetch makes one request through a CONNECT tunnel and reads to the end
	// of the stream, so that every byte the proxy relays is seen here too.
	fetch := func(method, host, target string, body int) error {
		address := proxy
		if tun {
			address = host + ":443" // straight out, into the device
		}
		conn, err := net.DialTimeout("tcp", address, 15*time.Second)
		if err != nil {
			return err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(90 * time.Second))
		if !tun {
			fmt.Fprintf(conn, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", host, host)
			br := bufio.NewReader(conn)
			resp, err := http.ReadResponse(br, nil)
			if err != nil {
				return err
			}
			if resp.StatusCode != 200 {
				return fmt.Errorf("CONNECT: %s", resp.Status)
			}
			if br.Buffered() != 0 {
				return fmt.Errorf("data before the tunnel was used")
			}
		}
		// From here on it is the tunnel: count it.
		tc := tls.Client(meter{conn, &sent, &received}, &tls.Config{ServerName: host})
		fmt.Fprintf(tc, "%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\nContent-Length: %d\r\n\r\n", method, target, host, body)
		if body > 0 {
			if _, err := io.CopyN(tc, zeros{}, int64(body)); err != nil {
				return err
			}
		}
		n, err := io.Copy(io.Discard, tc)
		if n == 0 {
			return fmt.Errorf("no response: %v", err)
		}
		return nil
	}

	compare := func(step string) {
		t.Helper()
		var s Stats
		for range 30 { // the last bytes may still be on their way through
			s = e.Stats()
			if s.Upload == sent.Load() && s.Download == received.Load() {
				break
			}
			if tun && s.Upload >= sent.Load() && s.Download >= received.Load() {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if tun {
			t.Logf("%-28s client sent %9d received %10d | shown upload %9d (+%d) download %10d (+%d) | connections %d",
				step, sent.Load(), received.Load(), s.Upload, int64(s.Upload-sent.Load()), s.Download, int64(s.Download-received.Load()), s.Connections)
			if s.Upload < sent.Load() || s.Download < received.Load() {
				t.Errorf("%s: less is shown than the client alone sent or received", step)
			}
			return
		}
		t.Logf("%-28s client sent %9d received %10d | shown upload %9d download %10d | connections %d",
			step, sent.Load(), received.Load(), s.Upload, s.Download, s.Connections)
		if s.Upload != sent.Load() || s.Download != received.Load() {
			t.Errorf("%s: the counters differ from what the client saw", step)
		}
	}

	const host = "speed.cloudflare.com"
	if err := fetch("GET", host, "/__down?bytes=10000000", 0); err != nil {
		t.Fatalf("download: %v", err)
	}
	compare("download 10 MB")
	if err := fetch("POST", host, "/__up", 3_000_000); err != nil {
		t.Fatalf("upload: %v", err)
	}
	compare("upload 3 MB")

	if tun {
		// UDP: time queries, 48 bytes each way.
		conn, err := net.Dial("udp", "162.159.200.1:123") // time.cloudflare.com
		if err != nil {
			t.Fatal(err)
		}
		query := make([]byte, 48)
		query[0] = 0x23 // NTP version 4, client
		reply := make([]byte, 512)
		answered := 0
		for range 20 {
			n, _ := conn.Write(query)
			sent.Add(uint64(n))
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			if n, err := conn.Read(reply); err == nil {
				received.Add(uint64(n))
				answered++
			}
		}
		conn.Close()
		compare(fmt.Sprintf("UDP: %d of 20 answered", answered))
		if answered == 0 {
			t.Error("no UDP reply came back")
		}
	}

	// Four at once, watched once a second.
	var wg sync.WaitGroup
	done := make(chan struct{})
	var most int64
	go func() {
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		var lastShown, lastSeen uint64
		for {
			select {
			case <-done:
				return
			case <-tick.C:
				s := e.Stats()
				most = max(most, s.Connections)
				t.Logf("  per second: shown %8d B/s, client %8d B/s, connections %d",
					s.Download-lastShown, received.Load()-lastSeen, s.Connections)
				lastShown, lastSeen = s.Download, received.Load()
			}
		}
	}()
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := fetch("GET", host, "/__down?bytes=8000000", 0); err != nil {
				t.Errorf("parallel download: %v", err)
			}
		}()
	}
	wg.Wait()
	close(done)
	compare("4 downloads of 8 MB at once")
	if most < 4 || !tun && most != 4 {
		t.Errorf("at most %d connections were shown while 4 were open", most)
	}
	for range 30 {
		if e.Stats().Connections == 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if n := e.Stats().Connections; n != 0 && !tun {
		t.Errorf("%d connections are still shown after all were closed", n)
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }
