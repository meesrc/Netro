package route

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"

	"netro/internal/config"
	"netro/internal/outbound"
)

func builtin(t *testing.T, id string) *Router {
	t.Helper()
	for _, rs := range config.DefaultRuleSets() {
		if rs.ID == id {
			r, err := New(rs)
			if err != nil {
				t.Fatal(err)
			}
			return r
		}
	}
	t.Fatalf("no built-in rule set %q", id)
	return nil
}

func addr(s string) func() netip.Addr {
	return func() netip.Addr {
		if s == "" {
			return netip.Addr{}
		}
		return netip.MustParseAddr(s)
	}
}

func TestBypassChina(t *testing.T) {
	r := builtin(t, config.RuleBypassCN)
	cases := []struct {
		domain, ip string
		want       config.Action
	}{
		{"", "114.114.114.114", config.ActionDirect}, // China
		{"", "223.5.5.5", config.ActionDirect},       // China
		{"", "1.1.1.1", config.ActionProxy},
		{"", "8.8.8.8", config.ActionProxy},
		{"", "192.168.1.10", config.ActionDirect}, // LAN
		{"", "127.0.0.1", config.ActionDirect},
		{"", "::ffff:10.0.0.1", config.ActionDirect}, // IPv4-mapped
		{"", "2400:3200::1", config.ActionDirect},    // China, IPv6
		{"", "2606:4700:4700::1111", config.ActionProxy},
		{"www.example.cn", "1.1.1.1", config.ActionDirect},       // .cn is in the domain list
		{"www.baidu.com", "103.235.47.188", config.ActionDirect}, // China site served from abroad
		{"Passport.Baidu.com.", "", config.ActionDirect},
		{"notbaidu.com", "8.8.8.8", config.ActionProxy}, // suffixes match on label boundaries
		{"www.google.com", "142.250.1.1", config.ActionProxy},
		{"Example.CN.", "", config.ActionDirect},
		{"notcn.com", "", config.ActionProxy}, // unresolvable: let the proxy try
		{"cn.example.com", "8.8.8.8", config.ActionProxy},
	}
	for _, c := range cases {
		if got := r.Match(c.domain, addr(c.ip)); got != c.want {
			t.Errorf("Match(%q, %q) = %s, want %s", c.domain, c.ip, got, c.want)
		}
	}
}

func TestChinaSiteSkipsLookup(t *testing.T) {
	r := builtin(t, config.RuleBypassCN)
	got := r.Match("www.qq.com", func() netip.Addr {
		t.Fatal("a listed domain was resolved although its name already decides")
		return netip.Addr{}
	})
	if got != config.ActionDirect {
		t.Fatalf("got %s", got)
	}
}

func TestGlobalNeverResolves(t *testing.T) {
	r := builtin(t, config.RuleGlobal)
	got := r.Match("example.com", func() netip.Addr {
		t.Fatal("the address was looked up although no rule needs it")
		return netip.Addr{}
	})
	if got != config.ActionProxy {
		t.Fatalf("got %s", got)
	}
}

func TestCustomRulesFirstMatchWins(t *testing.T) {
	r, err := New(config.RuleSet{Name: "t", Default: config.ActionDirect, Rules: []config.Rule{
		{Type: "domain-keyword", Value: "ads", Action: "block"},
		{Type: "domain", Value: "exact.example.com", Action: "proxy"},
		{Type: "domain-suffix", Value: "*.example.com", Action: "block"},
		{Type: "ip-cidr", Value: "203.0.113.7", Action: "proxy"},
		{Type: "ip-cidr", Value: "203.0.113.0/24", Action: "block"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		domain, ip string
		want       config.Action
	}{
		{"ads.example.org", "", config.ActionBlock},
		{"exact.example.com", "", config.ActionProxy},
		{"other.example.com", "", config.ActionBlock},
		{"example.com", "", config.ActionBlock},
		{"badexample.com", "", config.ActionDirect}, // suffix matches on label boundaries only
		{"", "203.0.113.7", config.ActionProxy},
		{"", "203.0.113.8", config.ActionBlock},
		{"", "198.51.100.1", config.ActionDirect},
	}
	for _, c := range cases {
		if got := r.Match(c.domain, addr(c.ip)); got != c.want {
			t.Errorf("Match(%q, %q) = %s, want %s", c.domain, c.ip, got, c.want)
		}
	}
}

func TestInvalidRules(t *testing.T) {
	for _, rule := range []config.Rule{
		{Type: "ip-cidr", Value: "not-an-ip", Action: "direct"},
		{Type: "geoip", Value: "xx", Action: "direct"},
		{Type: "geosite", Value: "xx", Action: "direct"},
		{Type: "nonsense", Value: "x", Action: "direct"},
		{Type: "domain", Value: "example.com", Action: "maybe"},
		{Type: "domain", Value: "", Action: "direct"},
	} {
		if _, err := New(config.RuleSet{Name: "t", Rules: []config.Rule{rule}}); err == nil {
			t.Errorf("rule %+v was accepted", rule)
		}
	}
}

// failingProxy stands in for the upstream: reaching it means the router chose
// "proxy".
type failingProxy struct{}

var errProxyUsed = errors.New("proxy used")

func (failingProxy) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, errProxyUsed
}
func (failingProxy) ListenPacket(context.Context) (outbound.PacketConn, error) {
	return nil, errProxyUsed
}
func (failingProxy) SupportsUDP() bool { return false }

func TestDialerRoutes(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("hi"))
			c.Close()
		}
	}()

	router, err := New(config.RuleSet{Name: "t", Default: config.ActionProxy, Rules: []config.Rule{
		{Type: "geoip", Value: "private", Action: "direct"},
		{Type: "ip-cidr", Value: "203.0.113.0/24", Action: "block"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	d := NewDialer(router, failingProxy{}, &outbound.Direct{})
	ctx := context.Background()

	// Loopback is "private" -> connects directly, never touching the proxy.
	conn, err := d.DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("direct dial: %v", err)
	}
	got, _ := io.ReadAll(conn)
	conn.Close()
	if string(got) != "hi" {
		t.Fatalf("direct read %q", got)
	}

	if _, err := d.DialContext(ctx, "tcp", "203.0.113.5:443"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("blocked destination: got %v", err)
	}
	if _, err := d.DialContext(ctx, "tcp", "8.8.8.8:443"); !errors.Is(err, errProxyUsed) {
		t.Fatalf("default destination: got %v", err)
	}

	// UDP: direct is always possible, proxy only if the upstream can, block never.
	if !d.UDPAllowed(netip.AddrPort{}, netip.MustParseAddrPort("192.168.1.1:53"), "") {
		t.Error("direct UDP refused")
	}
	if d.UDPAllowed(netip.AddrPort{}, netip.MustParseAddrPort("8.8.8.8:443"), "") {
		t.Error("UDP accepted for a proxy without UDP support")
	}
	if d.UDPAllowed(netip.AddrPort{}, netip.MustParseAddrPort("203.0.113.5:443"), "") {
		t.Error("blocked UDP accepted")
	}

	// TUN mode: only the address is known, the name comes from the DNS answers.
	byName, err := New(config.RuleSet{Name: "t", Default: config.ActionProxy, Rules: []config.Rule{
		{Type: "domain-suffix", Value: "blocked.example", Action: "block"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	d = NewDialer(byName, failingProxy{}, &outbound.Direct{})
	d.Reverse = func(ip netip.Addr) string {
		if ip == netip.MustParseAddr("198.51.100.9") {
			return "www.blocked.example"
		}
		return ""
	}
	if _, err := d.DialContext(ctx, "tcp", "198.51.100.9:443"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("reverse-mapped domain rule: got %v", err)
	}
	if _, err := d.DialContext(ctx, "tcp", "198.51.100.10:443"); !errors.Is(err, errProxyUsed) {
		t.Fatalf("unmapped address: got %v", err)
	}

	// A name sniffed from the connection applies to an address nobody
	// resolved through us, and overrides what the reverse mapping says.
	if !d.NeedsDomain() {
		t.Fatal("domain rules present but NeedsDomain is false")
	}
	if _, err := d.DialNamed(ctx, "tcp", "198.51.100.10:443", "cdn.blocked.example"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("sniffed name on an unmapped address: got %v", err)
	}
	// The same for UDP, where the name comes from the QUIC handshake.
	if _, err := d.ListenPacketTo(ctx, netip.MustParseAddrPort("198.51.100.10:443"), "cdn.blocked.example"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("sniffed name on a UDP flow: got %v", err)
	}
	if d.UDPAllowed(netip.AddrPort{}, netip.MustParseAddrPort("198.51.100.10:443"), "cdn.blocked.example") {
		t.Error("UDP flow to a blocked name accepted")
	}
	if _, err := d.DialNamed(ctx, "tcp", "198.51.100.9:443", "fine.example"); !errors.Is(err, errProxyUsed) {
		t.Fatalf("sniffed name against the reverse mapping: got %v", err)
	}
}

func TestGeositeLists(t *testing.T) {
	r, err := New(config.RuleSet{Name: "t", Default: config.ActionDirect, Rules: []config.Rule{
		{Type: "geosite", Value: "category-ads-all", Action: "block"},
		{Type: "geosite", Value: "github", Action: "proxy"},
		{Type: "geosite", Value: "geolocation-!cn", Action: "proxy"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	for domain, want := range map[string]config.Action{
		"doubleclick.net":           config.ActionBlock,
		"raw.githubusercontent.com": config.ActionProxy,
		"www.youtube.com":           config.ActionProxy,
		"www.baidu.com":             config.ActionDirect,
	} {
		if got := r.Match(domain, addr("")); got != want {
			t.Errorf("Match(%q) = %s, want %s", domain, got, want)
		}
	}
}

// A subscription-sized rule set must still be quick, and merging runs of
// rules must not change which rule wins.
func TestLargeRuleSetKeepsOrder(t *testing.T) {
	var rules []config.Rule
	for i := range 50000 {
		rules = append(rules, config.Rule{Type: "domain-suffix", Value: fmt.Sprintf("site%d.example", i), Action: "direct"})
	}
	rules = append(rules,
		config.Rule{Type: "domain", Value: "a.site7.example", Action: "block"}, // shadowed by the run above
		config.Rule{Type: "domain-suffix", Value: "late.example", Action: "block"},
		config.Rule{Type: "ip-cidr", Value: "203.0.113.0/24", Action: "block"},
		config.Rule{Type: "ip-cidr", Value: "203.0.113.9", Action: "direct"}, // shadowed
	)
	r, err := New(config.RuleSet{Name: "big", Default: config.ActionProxy, Rules: rules})
	if err != nil {
		t.Fatal(err)
	}
	// direct names, block names, block addresses, direct addresses
	if len(r.rules) != 4 {
		t.Errorf("compiled into %d matchers, want 4 (runs merged)", len(r.rules))
	}
	cases := []struct {
		domain, ip string
		want       config.Action
	}{
		{"www.site49999.example", "", config.ActionDirect},
		{"a.site7.example", "", config.ActionDirect},
		{"x.late.example", "", config.ActionBlock},
		{"", "203.0.113.9", config.ActionBlock},
		{"other.example", "8.8.8.8", config.ActionProxy},
	}
	for _, c := range cases {
		if got := r.Match(c.domain, addr(c.ip)); got != c.want {
			t.Errorf("Match(%q, %q) = %s, want %s", c.domain, c.ip, got, c.want)
		}
	}
}
