package engine

import (
	"slices"
	"testing"

	"netro/internal/config"
	"netro/internal/logx"
	"netro/internal/xray"
)

// In TUN mode the Xray core's way to its servers is let out directly by
// their addresses too, not only by name (with REALITY the name seen in the
// connection is another site's).
func TestXrayRulesHoldServerAddresses(t *testing.T) {
	o, err := xray.Parse(`{"protocol":"socks","settings":{"servers":[{"address":"localhost","port":1080},{"address":"192.0.2.7","port":1080}]}}`)
	if err != nil {
		t.Fatal(err)
	}
	rules := New(logx.New(10), "").xrayRules(o)
	has := func(typ, value string) bool {
		return slices.ContainsFunc(rules, func(r config.Rule) bool {
			return r.Type == typ && r.Value == value && r.Action == config.ActionDirect
		})
	}
	for _, want := range []struct{ typ, value string }{
		{config.RuleDomain, "localhost"},
		{config.RuleIPCIDR, "127.0.0.1/32"},
		{config.RuleIPCIDR, "192.0.2.7/32"},
	} {
		if !has(want.typ, want.value) {
			t.Errorf("no %s %s rule in %v", want.typ, want.value, rules)
		}
	}
}
