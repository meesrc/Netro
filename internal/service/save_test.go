package service

import (
	"os"
	"path/filepath"
	"testing"

	"netro/internal/config"
	"netro/internal/engine"
	"netro/internal/logx"
)

// A change that could not be written is not half there.
func TestFailedSaveChangesNothing(t *testing.T) {
	dir := t.TempDir()
	// The data folder is a file: nothing can be written into it.
	blocked := filepath.Join(dir, "data")
	if err := os.WriteFile(blocked, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	log := logx.New(50)
	s := &Service{store: config.NewStoreAt(filepath.Join(blocked, "config.json")), log: log, engine: engine.New(log, dir), cfg: config.Default(), Emit: func(string, any) {}}
	s.remember()

	if _, err := s.SaveProfile(config.Profile{Name: "a", Type: config.ProxySOCKS5, Host: "h", Port: 1}); err == nil {
		t.Fatal("saving worked")
	}
	if n := len(s.GetConfig().Profiles); n != 0 {
		t.Errorf("%d servers after a save that failed", n)
	}
	settings := s.GetConfig().Settings
	settings.MixedPort = 12345
	if err := s.UpdateSettings(settings); err == nil {
		t.Fatal("saving the settings worked")
	}
	if port := s.GetConfig().Settings.MixedPort; port != 7890 {
		t.Errorf("the port after a save that failed: %d", port)
	}

	// Once it can be written, changes stay, and a later failure goes back
	// to them, not to the beginning.
	if err := os.Remove(blocked); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveProfile(config.Profile{Name: "a", Type: config.ProxySOCKS5, Host: "h", Port: 1}); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(blocked); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(blocked, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveProfile(config.Profile{Name: "b", Type: config.ProxySOCKS5, Host: "h", Port: 2}); err == nil {
		t.Fatal("saving worked again")
	}
	if got := s.GetConfig().Profiles; len(got) != 1 || got[0].Name != "a" {
		t.Errorf("servers: %+v", got)
	}
}
