package service

import (
	"path/filepath"
	"strings"
	"testing"

	"netro/internal/config"
	"netro/internal/engine"
	"netro/internal/logx"
)

func TestLogin(t *testing.T) {
	dir := t.TempDir()
	log := logx.New(50)
	s := &Service{store: config.NewStoreAt(filepath.Join(dir, "config.json")), log: log, engine: engine.New(log, dir), cfg: config.Default(), Emit: func(string, any) {}}
	if st := s.LoginState(); st.Required || !st.Unlocked {
		t.Fatalf("a new installation asks for a login: %+v", st)
	}
	if err := s.SetLogin(true, "", "secret", ""); err == nil {
		t.Error("no username was accepted")
	}
	if err := s.SetLogin(true, "admin", "", ""); err == nil {
		t.Error("no password was accepted")
	}
	if err := s.SetLogin(true, " admin ", "secret", ""); err != nil {
		t.Fatal(err)
	}
	stamp := s.loginStamp()

	// The password is not kept, and what is kept does not reach the interface.
	s.mu.Lock()
	login := s.cfg.Login
	s.mu.Unlock()
	if login.Username != "admin" || login.Hash == "" || strings.Contains(login.Hash+login.Salt, "secret") {
		t.Errorf("stored: %+v", login)
	}
	if shown := s.GetConfig().Login; shown.Hash != "" || shown.Salt != "" || !shown.HasPassword || !shown.Enabled || shown.Username != "admin" {
		t.Errorf("shown: %+v", shown)
	}

	// A program started anew asks.
	s.mu.Lock()
	s.unlocked = false
	s.mu.Unlock()
	if st := s.LoginState(); !st.Required || st.Unlocked {
		t.Errorf("state: %+v", st)
	}
	if err := s.Login("admin", "wrong"); err == nil {
		t.Error("a wrong password was accepted")
	}
	if st := s.LoginState(); st.Unlocked {
		t.Error("unlocked by a wrong password")
	}
	if err := s.Login("admin", "secret"); err != nil {
		t.Error(err)
	}
	if st := s.LoginState(); !st.Unlocked {
		t.Error("still locked")
	}

	// Changing it takes the current password, not only being signed in.
	if err := s.SetLogin(true, "root", "", "wrong"); err == nil {
		t.Error("changed with a wrong current password")
	}
	if err := s.SetLogin(false, "", "", ""); err == nil || !s.loginRequired() {
		t.Error("switched off without the current password")
	}
	if s.loginStamp() != stamp {
		t.Error("a refused change changed the login")
	}

	// An empty password keeps the one there is; a new one changes the stamp.
	if err := s.SetLogin(true, "root", "", "secret"); err != nil {
		t.Fatal(err)
	}
	if err := s.checkLogin("root", "secret"); err != nil {
		t.Error(err)
	}
	if s.loginStamp() == stamp {
		t.Error("the stamp did not change with the username")
	}
	// Other settings leave the login alone.
	if err := s.UpdateSettings(s.GetConfig().Settings); err != nil {
		t.Fatal(err)
	}
	if !s.loginRequired() {
		t.Error("the login was lost with the settings")
	}

	// The proxy is opened to the internet only with the login there, and
	// then never without a username and password of its own.
	open := s.GetConfig().Settings
	open.AllowWAN = true
	if err := s.UpdateSettings(open); err != nil {
		t.Fatal(err)
	}
	made := s.GetConfig().Settings
	if len(made.ProxyUser) != 8 || len(made.ProxyPass) != 16 {
		t.Errorf("made up: %q %q", made.ProxyUser, made.ProxyPass)
	}
	made.ProxyUser, made.ProxyPass = " me ", "mine"
	if err := s.UpdateSettings(made); err != nil {
		t.Fatal(err)
	}
	if kept := s.GetConfig().Settings; kept.ProxyUser != "me" || kept.ProxyPass != "mine" {
		t.Errorf("kept: %q %q", kept.ProxyUser, kept.ProxyPass)
	}
	made.ProxyPass = ""
	if err := s.UpdateSettings(made); err != nil {
		t.Fatal(err)
	}
	if again := s.GetConfig().Settings; len(again.ProxyPass) != 16 {
		t.Errorf("an emptied password: %q", again.ProxyPass)
	}
	if err := s.SetLogin(false, "", "", "secret"); err == nil {
		t.Error("the login went while the proxy was open to the internet")
	}
	open.AllowWAN = false
	if err := s.UpdateSettings(open); err != nil {
		t.Fatal(err)
	}
	if err := s.SetLogin(false, "", "", "secret"); err != nil {
		t.Fatal(err)
	}
	open.AllowWAN = true
	if err := s.UpdateSettings(open); err == nil || s.GetConfig().Settings.AllowWAN {
		t.Error("open to the internet without a login")
	}
	if s.loginRequired() || s.checkLogin("x", "y") != nil {
		t.Error("still asked for after it was switched off")
	}
}
