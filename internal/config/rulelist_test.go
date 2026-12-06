package config

import (
	"slices"
	"strings"
	"testing"
)

func TestParseRuleList(t *testing.T) {
	text := `# a mixed bag of the dialects found in the wild
payload:
  - DOMAIN-SUFFIX,example.com
  - DOMAIN,exact.example.org,DIRECT
  - DOMAIN-KEYWORD,tracker,REJECT
  - IP-CIDR,10.1.0.0/16,Some Proxy Group,no-resolve
  - IP-CIDR6,2001:db8::/32
  - GEOIP,CN,DIRECT
  - GEOIP,LAN,DIRECT
  - GEOSITE,category-ads-all,REJECT
  - PROCESS-NAME,Curl.exe,DIRECT
  - PROCESS-PATH,C:\Program Files\App\App.exe,PROXY
  - USER-AGENT,curl*,DIRECT
  - '+.clash-domain.example'
  - '192.0.2.0/24'
domain-suffix,own.example,block
full:full.example.net
domain:suffix.example.net
keyword:kw
regexp:^ads\d+\.example$
plain.example.net @ads
server=/dnsmasq.example/114.114.114.114
0.0.0.0 hosts.example
||adblock.example^
198.51.100.7
justaword
geosite,no-such-list,direct
DOMAIN-SUFFIX,trailing.example # inline comment
`
	rules, skipped := ParseRuleList(text, ActionDirect)
	var got []string
	for _, r := range rules {
		got = append(got, r.Type+","+r.Value+","+string(r.Action))
	}
	want := []string{
		"domain-suffix,example.com,direct",
		"domain,exact.example.org,direct",
		"domain-keyword,tracker,block",
		"ip-cidr,10.1.0.0/16,direct", // an unknown policy name means "the list's action"
		"ip-cidr,2001:db8::/32,direct",
		"geoip,cn,direct",
		"geoip,private,direct",
		"geosite,category-ads-all,block",
		"process,Curl.exe,direct", // program names keep their spelling
		`process-path,C:\Program Files\App\App.exe,proxy`,
		"domain-suffix,clash-domain.example,direct",
		"ip-cidr,192.0.2.0/24,direct",
		"domain-suffix,own.example,block",
		"domain,full.example.net,direct",
		"domain-suffix,suffix.example.net,direct",
		"domain-keyword,kw,direct",
		"domain-suffix,plain.example.net,direct",
		"domain-suffix,dnsmasq.example,direct",
		"domain,hosts.example,direct",
		"domain-suffix,adblock.example,direct",
		"ip-cidr,198.51.100.7/32,direct",
		"domain-suffix,trailing.example,direct",
	}
	if !slices.Equal(got, want) {
		t.Errorf("parsed rules differ:\n got %q\nwant %q", got, want)
	}
	// USER-AGENT, regexp:, the bare word and the unknown geosite list.
	if skipped != 4 {
		t.Errorf("skipped = %d, want 4", skipped)
	}
}

func TestSubscriptionValidate(t *testing.T) {
	rs := RuleSet{Name: "s", URL: " https://example.com/list.txt ", Rules: []Rule{{Type: "domain", Value: "x.example", Action: "direct"}}}
	if err := rs.Validate(); err != nil {
		t.Fatal(err)
	}
	if rs.URL != "https://example.com/list.txt" || rs.ListAction != ActionProxy || len(rs.Rules) != 0 || rs.Default != ActionProxy {
		t.Errorf("not normalised: %+v", rs)
	}
	for _, bad := range []string{"ftp://example.com/x", "example.com/list", "file:///etc/passwd", "https://"} {
		rs := RuleSet{Name: "s", URL: bad}
		if rs.Validate() == nil {
			t.Errorf("address %q was accepted", bad)
		}
	}
}

func TestProcessRuleValidation(t *testing.T) {
	for _, good := range []Rule{
		{Type: "process", Value: " Chrome.exe ", Action: "proxy"},
		{Type: "PROCESS", Value: "chrome", Action: "direct"},
		{Type: "process-path", Value: `C:\Program Files\Google\Chrome\Application\chrome.exe`, Action: "block"},
		{Type: "process-path", Value: "/Applications/Safari.app/Contents/MacOS/Safari", Action: "direct"},
	} {
		want := strings.TrimSpace(good.Value)
		if err := good.validate(); err != nil {
			t.Errorf("%+v: %v", good, err)
		} else if good.Value != want {
			t.Errorf("value changed from %q to %q", want, good.Value)
		}
	}
	for _, bad := range []Rule{
		{Type: "process", Value: "", Action: "proxy"},
		{Type: "process", Value: `C:\Windows\notepad.exe`, Action: "proxy"}, // a path where a name belongs
		{Type: "process", Value: "bin/app", Action: "proxy"},
		{Type: "process-path", Value: "chrome.exe", Action: "proxy"}, // a name where a path belongs
		{Type: "process", Value: "chrome.exe", Action: "maybe"},
	} {
		if err := bad.validate(); err == nil {
			t.Errorf("%+v was accepted", bad)
		}
	}
}

func TestParseRuleListEdgeCases(t *testing.T) {
	rules, skipped := ParseRuleList(`
payload:
2001:db8::
127.0.0.1 localhost
::1 ip6-localhost
0.0.0.0 0.0.0.0
0.0.0.0 ads.example.com
||tracker.example.com^$third-party
||plain.example.com^
`, ActionBlock)
	want := []Rule{
		{Type: RuleIPCIDR, Value: "2001:db8::/128", Action: ActionBlock},
		{Type: RuleDomain, Value: "ads.example.com", Action: ActionBlock},
		{Type: RuleDomainSuffix, Value: "tracker.example.com", Action: ActionBlock},
		{Type: RuleDomainSuffix, Value: "plain.example.com", Action: ActionBlock},
	}
	if len(rules) != len(want) {
		t.Fatalf("got %+v", rules)
	}
	for i, w := range want {
		if rules[i].Type != w.Type || rules[i].Action != w.Action || (rules[i].Value != w.Value && !(w.Type == RuleIPCIDR && rules[i].Value == "2001:db8::")) {
			t.Errorf("rule %d: %+v, want %+v", i, rules[i], w)
		}
	}
	if skipped != 3 {
		t.Errorf("skipped %d lines, want the 3 of the machine itself", skipped)
	}
}
