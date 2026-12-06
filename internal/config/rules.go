package config

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"

	"netro/internal/geo"
)

// Action is what happens to a connection.
type Action string

const (
	ActionProxy  Action = "proxy"  // send through the upstream proxy
	ActionDirect Action = "direct" // connect from this machine
	ActionBlock  Action = "block"  // refuse
)

// Rule types.
const (
	RuleDomain        = "domain"         // exact host name
	RuleDomainSuffix  = "domain-suffix"  // the name itself and every subdomain
	RuleDomainKeyword = "domain-keyword" // host name contains the text
	RuleIPCIDR        = "ip-cidr"        // destination address in the prefix
	RuleGeoIP         = "geoip"          // built-in address set: "cn" or "private"
	RuleGeoSite       = "geosite"        // built-in domain list: "cn", "category-ads-all", ...
	RuleProcess       = "process"        // file name of the program that opened the connection
	RuleProcessPath   = "process-path"   // its full path
)

// IDs of the rule sets a new installation starts with. RuleGlobal is built
// in and always exists; RuleBypassCN is an ordinary rule set that the user
// can edit, rename and delete.
const (
	RuleBypassCN = "bypass-cn"
	RuleGlobal   = "global"
)

// BypassCNName is the name RuleBypassCN starts with. While it still has it,
// the interface shows the name in its own language.
const BypassCNName = "Bypass mainland China"

// Rule is one line of a rule set.
type Rule struct {
	Type   string `json:"type"`
	Value  string `json:"value"`
	Action Action `json:"action"`
}

// RuleSet is an ordered list of rules; the first match decides, and Default
// applies when nothing matches.
type RuleSet struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Builtin bool   `json:"builtin"`
	Default Action `json:"default"`
	Rules   []Rule `json:"rules"`

	// URL makes this a subscription: the rules are downloaded from there
	// and kept in a file of their own (data/rules/<id>.list), so Rules stays
	// empty in the config file.
	URL string `json:"url"`
	// ListAction applies to subscription lines that name no action.
	ListAction Action `json:"listAction"`
	// UpdatedAt is when the subscription was last downloaded (Unix seconds).
	UpdatedAt int64 `json:"updatedAt"`
	// Count is the number of rules, kept so lists can show it without
	// loading a subscription.
	Count int `json:"count"`
}

// DefaultRuleSets returns the rule sets of a new installation. Only "Global"
// is built in: it cannot be edited or deleted and is restored on every
// load. "Bypass mainland China" is the user's from then on: what the file
// says about it is kept, and when the file does not have it, it was deleted.
func DefaultRuleSets() []RuleSet {
	return []RuleSet{
		{
			ID: RuleBypassCN, Name: BypassCNName, Default: ActionProxy,
			Rules: []Rule{
				// Known China sites are settled by name, without a lookup, even
				// when they resolve to servers abroad. Everything else falls
				// through to where its address is.
				{Type: RuleGeoSite, Value: "cn", Action: ActionDirect},
				{Type: RuleGeoIP, Value: "private", Action: ActionDirect},
				{Type: RuleGeoIP, Value: "cn", Action: ActionDirect},
			},
		},
		{ID: RuleGlobal, Name: "Global", Builtin: true, Default: ActionProxy, Rules: []Rule{}},
	}
}

// IsBuiltinRule reports whether id belongs to a built-in rule set.
func IsBuiltinRule(id string) bool { return id == RuleGlobal }

// FallbackRule is the rule set that takes over when the selected one is
// gone: "Bypass mainland China" while it exists, otherwise "Global".
func (c *Config) FallbackRule() string {
	if c.FindRuleSet(RuleBypassCN) != nil {
		return RuleBypassCN
	}
	return RuleGlobal
}

// FindRuleSet returns the rule set with the given id, or nil.
func (c *Config) FindRuleSet(id string) *RuleSet {
	for i := range c.RuleSets {
		if c.RuleSets[i].ID == id {
			return &c.RuleSets[i]
		}
	}
	return nil
}

// normalizeRuleSets keeps the valid rule sets of the file, with "Bypass
// mainland China" (if the file has it) and the built-in "Global" in front,
// and makes sure the selected set exists.
func (c *Config) normalizeRuleSets() {
	var first, rest []RuleSet
	seen := map[string]bool{RuleGlobal: true}
	for _, rs := range c.RuleSets {
		if rs.ID == "" || seen[rs.ID] {
			continue
		}
		rs.Builtin = false // also on "Bypass mainland China" of a file written when it was built in
		if rs.Validate() != nil {
			continue // a hand-edited file must not stop the app from starting
		}
		seen[rs.ID] = true
		if rs.ID == RuleBypassCN {
			first = append(first, rs)
		} else {
			rest = append(rest, rs)
		}
	}
	for _, rs := range DefaultRuleSets() {
		if rs.Builtin {
			first = append(first, rs)
		}
	}
	c.RuleSets = append(first, rest...)
	if c.FindRuleSet(c.Settings.RuleID) == nil {
		c.Settings.RuleID = c.FallbackRule()
	}
}

// Validate cleans the rule set up and reports the first problem, naming the
// offending rule by its 1-based position.
func (rs *RuleSet) Validate() error {
	rs.Name = strings.TrimSpace(rs.Name)
	if rs.Name == "" {
		return errors.New("name is required")
	}
	if rs.Default == "" {
		rs.Default = ActionProxy
	}
	if !validAction(rs.Default) {
		return fmt.Errorf("unknown default action %q", rs.Default)
	}
	rs.URL = strings.TrimSpace(rs.URL)
	if rs.URL != "" {
		u, err := url.Parse(rs.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("the subscription address must be an http:// or https:// URL")
		}
		if rs.ListAction == "" {
			rs.ListAction = ActionProxy
		}
		if !validAction(rs.ListAction) {
			return fmt.Errorf("unknown action %q", rs.ListAction)
		}
		rs.Rules = []Rule{}
		return nil
	}
	rs.ListAction, rs.UpdatedAt = "", 0
	if rs.Rules == nil {
		rs.Rules = []Rule{}
	}
	rs.Count = len(rs.Rules)
	for i := range rs.Rules {
		if err := rs.Rules[i].validate(); err != nil {
			return fmt.Errorf("rule %d: %w", i+1, err)
		}
	}
	return nil
}

func validAction(a Action) bool {
	return a == ActionProxy || a == ActionDirect || a == ActionBlock
}

func (r *Rule) validate() error {
	r.Type = strings.ToLower(strings.TrimSpace(r.Type))
	r.Value = strings.TrimSpace(r.Value)
	if r.Type != RuleProcess && r.Type != RuleProcessPath {
		// Program names and paths keep the spelling they were given; they
		// are compared without regard to case.
		r.Value = strings.ToLower(r.Value)
	}
	r.Action = Action(strings.ToLower(strings.TrimSpace(string(r.Action))))
	if !validAction(r.Action) {
		return fmt.Errorf("unknown action %q (use proxy, direct or block)", r.Action)
	}
	if r.Value == "" {
		return errors.New("value is empty")
	}
	switch r.Type {
	case RuleDomain, RuleDomainSuffix:
		// Accept the common "*.example.com" and ".example.com" spellings.
		r.Value = strings.TrimPrefix(r.Value, "*")
		r.Value = strings.Trim(r.Value, ".")
		if r.Value == "" || strings.ContainsAny(r.Value, " /:*") {
			return fmt.Errorf("%q is not a host name", r.Value)
		}
	case RuleDomainKeyword:
	case RuleIPCIDR:
		if addr, err := netip.ParseAddr(r.Value); err == nil {
			r.Value = netip.PrefixFrom(addr, addr.BitLen()).String()
		} else if prefix, err := netip.ParsePrefix(r.Value); err == nil {
			r.Value = prefix.Masked().String()
		} else {
			return fmt.Errorf("%q is not an IP address or CIDR range", r.Value)
		}
	case RuleGeoIP:
		if r.Value != "cn" && r.Value != "private" {
			return fmt.Errorf("unknown geoip set %q (available: cn, private)", r.Value)
		}
	case RuleGeoSite:
		if !geo.HasSite(r.Value) {
			return fmt.Errorf("unknown geosite list %q", r.Value)
		}
	case RuleProcess:
		if strings.ContainsAny(r.Value, `/\`) {
			return fmt.Errorf("%q is a path; use process-path for it, or give only the file name", r.Value)
		}
	case RuleProcessPath:
		if !strings.ContainsAny(r.Value, `/\`) {
			return fmt.Errorf("%q is not a full path; use process for a file name", r.Value)
		}
	default:
		return fmt.Errorf("unknown rule type %q", r.Type)
	}
	return nil
}
