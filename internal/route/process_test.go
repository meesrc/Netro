package route

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"netro/internal/config"
	"netro/internal/inbound"
	"netro/internal/outbound"
	"netro/internal/process"
)

func TestProcessRules(t *testing.T) {
	r, err := New(config.RuleSet{Name: "t", Default: config.ActionProxy, Rules: []config.Rule{
		{Type: "domain-suffix", Value: "always-direct.example", Action: "direct"},
		{Type: "process", Value: "Game.EXE", Action: "direct"},
		{Type: "process", Value: "updater.exe", Action: "direct"},
		{Type: "process-path", Value: `C:\Tools\Tracker\tracker.exe`, Action: "block"},
		{Type: "process-path", Value: "/opt/Tool/bin/tool", Action: "block"},
		{Type: "domain-suffix", Value: "blocked.example", Action: "block"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if !r.needsProcess {
		t.Fatal("needsProcess is false")
	}
	// Two runs of process rules, between the two domain rules.
	if len(r.rules) != 4 {
		t.Errorf("compiled into %d matchers, want 4", len(r.rules))
	}
	for _, c := range []struct {
		name, path, domain string
		want               config.Action
	}{
		{"game.exe", `D:\Games\game.exe`, "x.example", config.ActionDirect}, // names ignore case
		{"UPDATER.EXE", `D:\Games\UPDATER.EXE`, "x.example", config.ActionDirect},
		{"tracker.exe", `c:/tools/tracker/TRACKER.exe`, "x.example", config.ActionBlock}, // so do paths, and slashes
		{"tracker.exe", `C:\Other\tracker.exe`, "x.example", config.ActionProxy},         // same name, other place
		{"tool", "/opt/Tool/bin/tool", "x.example", config.ActionBlock},
		{"browser", "/usr/bin/browser", "x.example", config.ActionProxy},
		{"browser", "/usr/bin/browser", "www.blocked.example", config.ActionBlock},                    // later rules still apply
		{"tracker.exe", `C:\Tools\Tracker\tracker.exe`, "always-direct.example", config.ActionDirect}, // first match wins
		{"", "", "x.example", config.ActionProxy},                                                     // unknown program
	} {
		got := r.MatchFrom(c.domain, addr(""), func() process.Info { return process.Info{Name: c.name, Path: c.path} })
		if got != c.want {
			t.Errorf("%s (%s) -> %s: got %s, want %s", c.name, c.path, c.domain, got, c.want)
		}
	}
	// Without an origin, process rules are passed over.
	if got := r.Match("x.example", addr("")); got != config.ActionProxy {
		t.Errorf("no origin: %s", got)
	}

	// The program is looked up at most once, and not at all when an earlier
	// rule decides or when there are no process rules.
	calls := 0
	count := func() process.Info { calls++; return process.Info{Name: "other"} }
	r.MatchFrom("x.example", addr(""), count)
	if calls != 1 {
		t.Errorf("%d lookups for one connection", calls)
	}
	calls = 0
	r.MatchFrom("always-direct.example", addr(""), count)
	if calls != 0 {
		t.Error("the program was looked up although a domain rule had decided")
	}
	plain, _ := New(config.RuleSet{Name: "p", Default: config.ActionProxy, Rules: []config.Rule{{Type: "geoip", Value: "private", Action: "direct"}}})
	if plain.needsProcess {
		t.Error("needsProcess without process rules")
	}
}

func TestDialerUsesTheOrigin(t *testing.T) {
	r, err := New(config.RuleSet{Name: "t", Default: config.ActionProxy, Rules: []config.Rule{
		{Type: "process", Value: "tracker", Action: "block"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	d := NewDialer(r, failingProxy{}, &outbound.Direct{})
	from := netip.MustParseAddrPort("127.0.0.1:50001")
	d.Process = func(network string, source netip.AddrPort) process.Info {
		if network == "tcp" && source == from || network == "udp" && source.Port() == 50002 {
			return process.Info{Name: "tracker", Path: "/usr/bin/tracker"}
		}
		return process.Info{}
	}
	ctx := process.WithSource(context.Background(), "tcp", from)
	if _, err := d.DialContext(ctx, "tcp", "198.51.100.1:443"); !errors.Is(err, ErrBlocked) {
		t.Errorf("connection of the blocked program: %v", err)
	}
	other := process.WithSource(context.Background(), "tcp", netip.MustParseAddrPort("127.0.0.1:50009"))
	if _, err := d.DialContext(other, "tcp", "198.51.100.1:443"); !errors.Is(err, errProxyUsed) {
		t.Errorf("connection of another program: %v", err)
	}
	if _, err := d.DialContext(context.Background(), "tcp", "198.51.100.1:443"); !errors.Is(err, errProxyUsed) {
		t.Errorf("connection without an origin: %v", err)
	}
	udp := netip.MustParseAddrPort("10.0.0.2:50002")
	if d.UDPAllowed(udp, netip.MustParseAddrPort("198.51.100.1:443"), "") {
		t.Error("UDP flow of the blocked program was allowed")
	}
	if _, err := d.ListenPacketTo(process.WithSource(context.Background(), "udp", udp), netip.MustParseAddrPort("198.51.100.1:443"), ""); !errors.Is(err, ErrBlocked) {
		t.Errorf("UDP flow of the blocked program: %v", err)
	}
}

// End to end on the system the tests run on: a request made by this test
// binary through the local proxy port is recognised as coming from it.
func TestProcessRuleThroughLocalProxy(t *testing.T) {
	if !process.Supported {
		t.Skip("process lookup is not supported here")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()

	connect := func(rules []config.Rule) int {
		t.Helper()
		r, err := New(config.RuleSet{Name: "t", Default: config.ActionDirect, Rules: rules})
		if err != nil {
			t.Fatal(err)
		}
		d := NewDialer(r, failingProxy{}, &outbound.Direct{})
		d.Process = process.NewFinder().Lookup
		server, err := inbound.Listen("127.0.0.1:0", d.DialContext, func(string, ...any) {})
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		conn, err := net.Dial("tcp", server.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target.Addr(), target.Addr())
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode
	}

	name := filepath.Base(exe)
	if code := connect([]config.Rule{{Type: "process", Value: strings.ToUpper(name), Action: "block"}}); code != http.StatusBadGateway {
		t.Errorf("rule naming this program (%s): status %d, want 502", name, code)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	if code := connect([]config.Rule{{Type: "process-path", Value: exe, Action: "block"}}); code != http.StatusBadGateway {
		t.Errorf("rule with this program's path (%s): status %d, want 502", exe, code)
	}
	if code := connect([]config.Rule{{Type: "process", Value: "some-other-program.exe", Action: "block"}}); code != http.StatusOK {
		t.Errorf("rule naming another program: status %d, want 200", code)
	}
}
