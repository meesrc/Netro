package service

import (
	"path/filepath"
	"testing"

	"netro/internal/config"
	"netro/internal/engine"
	"netro/internal/logx"
)

// "Bypass mainland China" can be edited and deleted like any rule set of the
// user's, and stays as it was left after a restart; "Global" cannot.
func TestBypassCNCanBeEditedAndDeleted(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	log := logx.New(50)
	s := &Service{store: config.NewStoreAt(path), log: log, engine: engine.New(log, dir), cfg: config.Default(), Emit: func(string, any) {}}

	edited := *s.cfg.FindRuleSet(config.RuleBypassCN)
	edited.Name = "Mine"
	edited.Rules = append(edited.Rules, config.Rule{Type: config.RuleDomainSuffix, Value: "example.com", Action: config.ActionDirect})
	if _, err := s.SaveRuleSet(edited); err != nil {
		t.Fatalf("editing it: %v", err)
	}
	again, err := config.NewStoreAt(path).Load()
	if err != nil {
		t.Fatal(err)
	}
	if rs := again.FindRuleSet(config.RuleBypassCN); rs == nil || rs.Name != "Mine" || len(rs.Rules) != 4 || rs.Builtin {
		t.Errorf("after a restart: %+v", rs)
	}

	global := *s.cfg.FindRuleSet(config.RuleGlobal)
	if _, err := s.SaveRuleSet(global); err == nil {
		t.Error("the built-in set was edited")
	}
	if err := s.DeleteRuleSet(config.RuleGlobal); err == nil {
		t.Error("the built-in set was deleted")
	}

	// It is the selected one: deleting it falls back to "Global".
	if err := s.DeleteRuleSet(config.RuleBypassCN); err != nil {
		t.Fatalf("deleting it: %v", err)
	}
	again, err = config.NewStoreAt(path).Load()
	if err != nil {
		t.Fatal(err)
	}
	if again.FindRuleSet(config.RuleBypassCN) != nil || again.Settings.RuleID != config.RuleGlobal || len(again.RuleSets) != 1 {
		t.Errorf("after deleting it and a restart: selected %q, sets %+v", again.Settings.RuleID, again.RuleSets)
	}
}
