package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestStoreRoundTrip(t *testing.T) {
	store := NewStoreAt(filepath.Join(t.TempDir(), "nested", "config.json"))

	cfg, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Settings.MixedPort != 7890 || cfg.Profiles == nil {
		t.Fatalf("missing file should yield defaults, got %+v", cfg)
	}

	cfg.Profiles = append(cfg.Profiles, Profile{ID: "a", Name: "home", Type: ProxySOCKS5, Host: "10.0.0.2", Port: 1080})
	cfg.ActiveID = "a"
	cfg.Settings.Mode = ModeTun
	if err := store.Save(cfg); err != nil {
		t.Fatal(err)
	}
	got, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got.ActiveID != "a" || len(got.Profiles) != 1 || got.Settings.Mode != ModeTun {
		t.Fatalf("round trip lost data: %+v", got)
	}
}

func TestNormalizeRepairsBadValues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	// An older or hand-edited file: unknown mode, port out of range, dangling
	// active id, and no tun section at all.
	raw := `{"profiles":[],"activeId":"gone","settings":{"mixedPort":99999,"mode":"vpn"}}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := NewStoreAt(path).Load()
	if err != nil {
		t.Fatal(err)
	}
	s := cfg.Settings
	if s.MixedPort != 7890 || s.Mode != ModeSystem || cfg.ActiveID != "" || s.Tun.DNS == "" || s.Tun.MTU == 0 {
		t.Fatalf("not normalised: %+v", cfg)
	}
}

func TestProfileValidate(t *testing.T) {
	p := Profile{Type: ProxyHTTP, Host: " proxy.example.com ", Port: 8080}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	if p.Host != "proxy.example.com" || p.Name != "proxy.example.com:8080" {
		t.Fatalf("not trimmed / named: %+v", p)
	}
	for _, bad := range []Profile{
		{Type: "vmess", Host: "h", Port: 1},
		{Type: ProxyHTTP, Host: "", Port: 1},
		{Type: ProxyHTTP, Host: "h", Port: 70000},
	} {
		if err := bad.Validate(); err == nil {
			t.Fatalf("expected error for %+v", bad)
		}
	}
}

func TestRuleSetsNormalize(t *testing.T) {
	c := Config{
		RuleSets: []RuleSet{
			{ID: RuleGlobal, Name: "tampered", Default: ActionBlock}, // built-ins are restored
			DefaultRuleSets()[0],
			{ID: "mine", Name: "Mine", Rules: []Rule{{Type: "IP-CIDR", Value: "10.1.2.3", Action: "Direct"}}},
			{ID: "broken", Name: "Broken", Rules: []Rule{{Type: "geoip", Value: "zz", Action: "direct"}}},
		},
		Settings: Settings{Mode: "manual", RuleID: "gone"},
	}
	c.Normalize()
	if c.Settings.Mode != ModeSystem {
		t.Errorf("manual mode became %q, want system", c.Settings.Mode)
	}
	if c.Settings.RuleID != RuleBypassCN {
		t.Errorf("unknown rule id became %q", c.Settings.RuleID)
	}
	if len(c.RuleSets) != 3 || c.RuleSets[0].ID != RuleBypassCN || c.RuleSets[1].ID != RuleGlobal || c.RuleSets[2].ID != "mine" {
		t.Fatalf("rule sets: %+v", c.RuleSets)
	}
	if g := c.RuleSets[1]; !g.Builtin || g.Default != ActionProxy || g.Name != "Global" {
		t.Errorf("built-in not restored: %+v", g)
	}
	if b := c.RuleSets[0]; b.Builtin {
		t.Errorf("\"Bypass mainland China\" is still built in: %+v", b)
	}
	if r := c.RuleSets[2].Rules[0]; r.Type != RuleIPCIDR || r.Value != "10.1.2.3/32" || r.Action != ActionDirect {
		t.Errorf("rule not canonicalised: %+v", r)
	}
}

// A file that cannot be parsed is set aside, not overwritten by the next
// save, and the lists of a good file are not mixed with the defaults.
func TestDamagedConfigIsKept(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(`{"profiles":[{"id":"a","name":"mine","pass`), 0o600); err != nil {
		t.Fatal(err)
	}
	store := NewStoreAt(path)
	cfg, err := store.Load()
	if err == nil {
		t.Fatal("a truncated file was accepted")
	}
	if err := store.Save(cfg); err != nil {
		t.Fatal(err)
	}
	kept, _ := filepath.Glob(path + ".bad-*")
	if len(kept) != 1 {
		t.Fatalf("the damaged file was not kept: %v", kept)
	}
	if data, _ := os.ReadFile(kept[0]); !strings.Contains(string(data), `"mine"`) {
		t.Errorf("the kept file holds %q", data)
	}
	if _, err := os.Stat(path + ".tmp"); err == nil {
		t.Error("a temporary file was left behind")
	}
	if again, err := store.Load(); err != nil || len(again.Profiles) != 0 {
		t.Errorf("after saving the defaults: %+v, %v", again.Profiles, err)
	}
}

func TestLoadDoesNotMixListsWithDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	// A hand-written set in first place, without a "rules" key.
	raw := `{"ruleSets":[{"id":"mine","name":"Mine","default":"direct"}],"settings":{"ruleId":"mine"}}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := NewStoreAt(path).Load()
	if err != nil {
		t.Fatal(err)
	}
	mine := cfg.FindRuleSet("mine")
	if mine == nil || len(mine.Rules) != 0 || mine.Builtin || mine.Default != ActionDirect {
		t.Errorf("the set picked up something from the defaults: %+v", mine)
	}
	if rs := cfg.FindRuleSet(RuleGlobal); rs == nil || !rs.Builtin {
		t.Error("the built-in set is missing")
	}
	// A file without it: it was deleted, and is not brought back.
	if cfg.FindRuleSet(RuleBypassCN) != nil {
		t.Error("\"Bypass mainland China\" came back")
	}
}

// "Bypass mainland China" is the user's: what the file says about it is
// kept, also when the file was written while it was still built in, and
// without it "Global" is what a missing selection falls back to.
func TestBypassCNIsAnOrdinaryRuleSet(t *testing.T) {
	if d := Default(); d.RuleSets[0].ID != RuleBypassCN || d.RuleSets[0].Builtin || len(d.RuleSets[0].Rules) != 3 || d.Settings.RuleID != RuleBypassCN {
		t.Fatalf("a new installation: %+v", d.RuleSets)
	}
	path := filepath.Join(t.TempDir(), "config.json")
	raw := `{"ruleSets":[
		{"id":"mine","name":"Mine","default":"proxy","rules":[]},
		{"id":"bypass-cn","name":"我的大陆规则","builtin":true,"default":"direct","rules":[{"type":"domain-suffix","value":"example.cn","action":"direct"}]},
		{"id":"global","name":"Changed","builtin":true,"default":"direct","rules":[]}],
		"settings":{"ruleId":"bypass-cn"}}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := NewStoreAt(path).Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.RuleSets) != 3 || cfg.RuleSets[0].ID != RuleBypassCN || cfg.RuleSets[1].ID != RuleGlobal || cfg.RuleSets[2].ID != "mine" {
		t.Fatalf("order: %+v", cfg.RuleSets)
	}
	if b := cfg.RuleSets[0]; b.Builtin || b.Name != "我的大陆规则" || b.Default != ActionDirect || len(b.Rules) != 1 || b.Rules[0].Value != "example.cn" {
		t.Errorf("the edited set was not kept: %+v", b)
	}
	if g := cfg.RuleSets[1]; !g.Builtin || g.Name != "Global" || g.Default != ActionProxy {
		t.Errorf("the built-in set was not restored: %+v", g)
	}
	if cfg.Settings.RuleID != RuleBypassCN || cfg.FallbackRule() != RuleBypassCN {
		t.Errorf("selected %q, fallback %q", cfg.Settings.RuleID, cfg.FallbackRule())
	}

	gone := Config{Settings: Settings{RuleID: RuleBypassCN}, RuleSets: []RuleSet{{ID: "mine", Name: "Mine"}}}
	gone.Normalize()
	if gone.Settings.RuleID != RuleGlobal || gone.FindRuleSet(RuleBypassCN) != nil {
		t.Errorf("without the set: selected %q, sets %+v", gone.Settings.RuleID, gone.RuleSets)
	}
}

// The language setting keeps every language the interface comes in, and
// anything else falls back to following the system.
func TestLanguageSetting(t *testing.T) {
	for _, lang := range append([]string{""}, Languages...) {
		c := Default()
		c.Settings.Language = lang
		c.Normalize()
		if c.Settings.Language != lang {
			t.Errorf("%q became %q", lang, c.Settings.Language)
		}
	}
	for _, lang := range []string{"xx", "EN", "zh-CN"} {
		c := Default()
		c.Settings.Language = lang
		c.Normalize()
		if c.Settings.Language != "" {
			t.Errorf("%q was kept", lang)
		}
	}
	if len(Languages) != 7 {
		t.Errorf("languages: %v", Languages)
	}
}

// What a hand-edited file may hold about the proxy for the internet is put
// into a shape both ways of signing in can carry, on a port of its own.
func TestWanSettingsNormalize(t *testing.T) {
	c := Default()
	c.Login = Login{Enabled: true, Username: "u", Salt: "00", Hash: "00"}
	c.Settings.AllowWAN = true
	c.Settings.MixedPort = 7891
	c.Settings.WanPort = 0 // becomes the default, which is the local port here
	c.Settings.WanHost = "not an address"
	c.Settings.ProxyUser = " a:b:c "
	c.Settings.ProxyPass = strings.Repeat("é", 200)
	c.Settings.Tun.DNS = " 1.1.1.1 "
	c.Normalize()
	s := c.Settings
	if !s.AllowWAN || s.WanPort == s.MixedPort || s.WanPort != 7892 || s.WanHost != "0.0.0.0" {
		t.Errorf("port and address: %+v", s)
	}
	if s.ProxyUser != "abc" || len(s.ProxyPass) > 255 || !utf8.ValidString(s.ProxyPass) || s.ProxyPass == "" {
		t.Errorf("username %q, password of %d bytes", s.ProxyUser, len(s.ProxyPass))
	}
	if s.Tun.DNS != "1.1.1.1" {
		t.Errorf("DNS: %q", s.Tun.DNS)
	}
	// Without the login there is no such port, and nothing is made up for it.
	d := Default()
	d.Settings.AllowWAN = true
	d.Normalize()
	if d.Settings.AllowWAN || d.Settings.ProxyUser != "" || d.Settings.ProxyPass != "" {
		t.Errorf("without a login: %+v", d.Settings)
	}
}
