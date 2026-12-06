package config

import (
	"net/netip"
	"strings"
)

// MaxListRules bounds how many rules one subscription may contribute.
const MaxListRules = 300000

var listTypes = map[string]string{
	"domain":         RuleDomain,
	"host":           RuleDomain,
	"domain-suffix":  RuleDomainSuffix,
	"host-suffix":    RuleDomainSuffix,
	"domain-keyword": RuleDomainKeyword,
	"host-keyword":   RuleDomainKeyword,
	"ip-cidr":        RuleIPCIDR,
	"ip-cidr6":       RuleIPCIDR,
	"ip6-cidr":       RuleIPCIDR,
	"geoip":          RuleGeoIP,
	"geosite":        RuleGeoSite,
	"process":        RuleProcess,
	"process-name":   RuleProcess,
	"process-path":   RuleProcessPath,
}

// listAction maps the policy column of a rule line to an action. Lists
// written for other clients name their own proxy groups there, which mean
// nothing here; those, like a missing column, get the fallback.
func listAction(policy string, fallback Action) Action {
	switch strings.ToLower(policy) {
	case "direct":
		return ActionDirect
	case "block", "reject", "reject-drop", "reject-tinygif", "reject-dict", "reject-array", "reject-200", "reject-img":
		return ActionBlock
	case "proxy":
		return ActionProxy
	}
	return fallback
}

// ParseRuleList reads a rule list as published for rule subscriptions. It is
// deliberately tolerant, because such lists come in many dialects:
//
//	domain-suffix,example.com,direct       this app's own format
//	DOMAIN-SUFFIX,example.com[,Policy]     Clash / Surge / Quantumult "classical" rules
//	  - DOMAIN-SUFFIX,example.com          the same inside a YAML "payload:" list
//	  - '+.example.com'                    Clash "domain" behaviour
//	  - '10.0.0.0/8'                       Clash "ipcidr" behaviour
//	example.com / full:a.example.com       v2ray style domain lists
//	server=/example.com/114.114.114.114    dnsmasq
//	0.0.0.0 ads.example.com                hosts files
//	||ads.example.com^                     simple adblock rules
//
// Lines that carry no action of their own get fallback. Lines that cannot be
// expressed (regular expressions, user agents, ...) are counted in skipped.
func ParseRuleList(text string, fallback Action) (rules []Rule, skipped int) {
	if !validAction(fallback) {
		fallback = ActionProxy
	}
	text = strings.TrimPrefix(text, "\ufeff")
	for line := range strings.Lines(text) {
		if len(rules) >= MaxListRules {
			skipped++
			continue
		}
		line = strings.TrimSpace(line)
		if i := strings.Index(line, " #"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		line = strings.TrimSpace(strings.TrimPrefix(line, "- "))
		line = strings.Trim(line, `'"`)
		if line == "" || line[0] == '#' || line[0] == ';' || line[0] == '!' || line[0] == '[' ||
			strings.HasPrefix(line, "//") || strings.HasSuffix(line, ":") && strings.Count(line, ":") == 1 {
			continue // comments, section headers, "payload:" (but not the address "2001:db8::")
		}
		r, ok := parseListLine(line, fallback)
		if !ok || r.validate() != nil {
			skipped++
			continue
		}
		rules = append(rules, r)
	}
	return rules, skipped
}

// hostsOwnNames are the entries a hosts file has for the machine itself.
var hostsOwnNames = map[string]bool{
	"localhost": true, "localhost.localdomain": true, "local": true, "broadcasthost": true,
	"ip6-localhost": true, "ip6-loopback": true, "ip6-localnet": true, "ip6-mcastprefix": true,
	"ip6-allnodes": true, "ip6-allrouters": true, "ip6-allhosts": true,
}

func parseListLine(line string, fallback Action) (Rule, bool) {
	if strings.Contains(line, ",") {
		parts := strings.Split(line, ",")
		for i := range parts {
			parts[i] = strings.TrimSpace(parts[i])
		}
		typ, ok := listTypes[strings.ToLower(parts[0])]
		if !ok || len(parts) < 2 {
			return Rule{}, false
		}
		value := parts[1] // validate() lowers what is case-insensitive
		if typ == RuleGeoIP && strings.EqualFold(value, "lan") {
			value = "private"
		}
		policy := ""
		if len(parts) > 2 {
			policy = parts[2]
		}
		return Rule{Type: typ, Value: value, Action: listAction(policy, fallback)}, true
	}

	// dnsmasq: server=/example.com/1.2.3.4, address=/example.com/
	if rest, ok := strings.CutPrefix(line, "server=/"); ok {
		line, _, _ = strings.Cut(rest, "/")
	} else if rest, ok := strings.CutPrefix(line, "address=/"); ok {
		line, _, _ = strings.Cut(rest, "/")
	}
	// adblock: ||example.com^
	if rest, ok := strings.CutPrefix(line, "||"); ok {
		// What follows the name ("^", "^$third-party") says when the rule
		// applies, which has no counterpart here.
		line, _, _ = strings.Cut(rest, "^")
		line, _, _ = strings.Cut(line, "$")
		line = strings.TrimRight(line, "|")
	}
	// v2ray lists may append " @attribute" tags.
	if i := strings.Index(line, " @"); i > 0 {
		line = strings.TrimSpace(line[:i])
	}
	// hosts: 0.0.0.0 example.com
	if f := strings.Fields(line); len(f) == 2 {
		if _, err := netip.ParseAddr(f[0]); err != nil {
			return Rule{}, false
		}
		// Every hosts file starts with the machine's own names; a block
		// list must not end up blocking "localhost".
		if _, err := netip.ParseAddr(f[1]); err == nil || hostsOwnNames[strings.ToLower(f[1])] {
			return Rule{}, false
		}
		return Rule{Type: RuleDomain, Value: f[1], Action: fallback}, true
	} else if len(f) != 1 {
		return Rule{}, false
	}

	switch {
	case strings.HasPrefix(line, "regexp:"), strings.HasPrefix(line, "include:"):
		return Rule{}, false
	case strings.HasPrefix(line, "full:"):
		return Rule{Type: RuleDomain, Value: line[len("full:"):], Action: fallback}, true
	case strings.HasPrefix(line, "domain:"):
		return Rule{Type: RuleDomainSuffix, Value: line[len("domain:"):], Action: fallback}, true
	case strings.HasPrefix(line, "keyword:"):
		return Rule{Type: RuleDomainKeyword, Value: line[len("keyword:"):], Action: fallback}, true
	}
	if _, err := netip.ParsePrefix(line); err == nil {
		return Rule{Type: RuleIPCIDR, Value: line, Action: fallback}, true
	}
	if _, err := netip.ParseAddr(line); err == nil {
		return Rule{Type: RuleIPCIDR, Value: line, Action: fallback}, true
	}
	// "+.example.com", ".example.com" and "example.com" all mean the domain
	// and its subdomains. v2ray lists may append "@attribute" tags.
	line, _, _ = strings.Cut(line, "@")
	line = strings.TrimPrefix(line, "+")
	if !strings.Contains(line, ".") && line != "cn" {
		return Rule{}, false // a bare word is more likely junk than a TLD
	}
	return Rule{Type: RuleDomainSuffix, Value: line, Action: fallback}, true
}
