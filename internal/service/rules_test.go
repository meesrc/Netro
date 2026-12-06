package service

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"netro/internal/config"
	"netro/internal/logx"
	"netro/internal/route"
)

// A downloaded subscription must reach the router with its rules. This once
// failed silently: the rules were emptied on the way and everything fell
// through to the default action.
func TestSubscriptionRulesReachTheRouter(t *testing.T) {
	dir := t.TempDir()
	s := &Service{store: config.NewStoreAt(filepath.Join(dir, "config.json")), log: logx.New(10)}
	rs := config.RuleSet{
		ID: "sub1", Name: "Sub", URL: "https://example.com/list.yaml",
		Default: config.ActionDirect, ListAction: config.ActionProxy,
	}

	if _, err := s.withRules(rs); err == nil {
		t.Fatal("a subscription without a downloaded list must be an error, not an empty rule set")
	}

	list := "payload:\n  - DOMAIN-SUFFIX,blocked.example,REJECT\n  - DOMAIN-SUFFIX,proxied.example\n  - IP-CIDR,203.0.113.0/24,DIRECT\n"
	if err := os.MkdirAll(filepath.Dir(s.listPath(rs.ID)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.listPath(rs.ID), []byte(list), 0o600); err != nil {
		t.Fatal(err)
	}

	loaded, err := s.withRules(rs)
	if err != nil {
		t.Fatal(err)
	}
	router, err := route.New(loaded)
	if err != nil {
		t.Fatal(err)
	}
	none := func() netip.Addr { return netip.Addr{} }
	for domain, want := range map[string]config.Action{
		"www.blocked.example": config.ActionBlock,
		"www.proxied.example": config.ActionProxy,  // no action in the list -> ListAction
		"other.example":       config.ActionDirect, // not listed -> Default
	} {
		if got := router.Match(domain, none); got != want {
			t.Errorf("Match(%q) = %s, want %s", domain, got, want)
		}
	}
}
