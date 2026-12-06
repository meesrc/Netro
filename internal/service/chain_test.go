package service

import (
	"path/filepath"
	"testing"

	"netro/internal/config"
	"netro/internal/engine"
	"netro/internal/logx"
)

func TestNodeChainProfiles(t *testing.T) {
	dir := t.TempDir()
	log := logx.New(50)
	s := &Service{
		store: config.NewStoreAt(filepath.Join(dir, "config.json")), log: log,
		engine: engine.New(log, dir), cfg: config.Default(), Emit: func(string, any) {},
	}
	add := func(p config.Profile) config.Profile {
		t.Helper()
		saved, err := s.SaveProfile(p)
		if err != nil {
			t.Fatal(err)
		}
		return saved
	}
	a := add(config.Profile{Name: "a", Type: config.ProxySOCKS5, Host: "127.0.0.1", Port: 1})
	b := add(config.Profile{Name: "b", Type: config.ProxyHTTP, Host: "127.0.0.1", Port: 2})
	c := add(config.Profile{Name: "c", Type: config.ProxySOCKS5, Host: "127.0.0.1", Port: 3})

	for label, ids := range map[string][]string{
		"one server":       {a.ID},
		"the same twice":   {a.ID, a.ID},
		"a missing server": {a.ID, "nope"},
	} {
		if _, err := s.SaveProfile(config.Profile{Type: config.ProxyChain, Chain: ids}); err == nil {
			t.Errorf("a chain of %s was saved", label)
		}
	}
	chain := add(config.Profile{Name: "abc", Type: config.ProxyChain, Chain: []string{a.ID, b.ID, c.ID}, Host: "x", Port: 9})
	if chain.Host != "" || chain.Port != 0 || len(chain.Chain) != 3 {
		t.Errorf("the saved chain: %+v", chain)
	}
	if _, err := s.SaveProfile(config.Profile{Type: config.ProxyChain, Chain: []string{a.ID, chain.ID}}); err == nil {
		t.Error("a chain holding a chain was saved")
	}
	// A plain server keeps no chain.
	if plain := add(config.Profile{Type: config.ProxyHTTP, Host: "h", Port: 1, Chain: []string{a.ID, b.ID}}); plain.Chain != nil {
		t.Errorf("a plain server kept a chain: %v", plain.Chain)
	}

	s.mu.Lock()
	hops, err := s.hops(*s.cfg.Find(chain.ID))
	s.mu.Unlock()
	if err != nil || len(hops) != 3 || hops[0].ID != a.ID || hops[2].ID != c.ID {
		t.Errorf("the servers of the chain: %v %+v", err, hops)
	}
	if _, err := s.TestChainHop([]string{a.ID, b.ID}, 2); err == nil {
		t.Error("a node beyond the end was tested")
	}
	if _, err := s.TestChainHop([]string{a.ID, "nope"}, 1); err == nil {
		t.Error("a missing node was tested")
	}

	// Deleting a server takes it out of the chains it was in.
	if err := s.DeleteProfile(b.ID); err != nil {
		t.Fatal(err)
	}
	if left := s.GetConfig(); len(s.cfg.Find(chain.ID).Chain) != 2 || left.Profiles[0].Chain != nil {
		t.Errorf("after deleting a server: %+v", s.cfg.Find(chain.ID).Chain)
	}
	if err := s.DeleteProfile(c.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.SetActive(chain.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Connect(); err == nil {
		s.Disconnect()
		t.Error("a chain of one server connected")
	}
}
