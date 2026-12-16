package service

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"netro/internal/config"
	"netro/internal/engine"
	"netro/internal/logx"
)

func TestServerSubscription(t *testing.T) {
	list := []string{
		"trojan://pw@a.example.com:443#A",
		"vless://b831381d-6324-4d53-ad4f-8cda48b30811@b.example.com:443?security=tls#B",
		"socks5://c.example.com:1080#C",
	}
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/sub" {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(base64.StdEncoding.EncodeToString([]byte(strings.Join(list, "\n")))))
	}))
	defer web.Close()

	dir := t.TempDir()
	log := logx.New(50)
	s := &Service{
		store: config.NewStoreAt(filepath.Join(dir, "config.json")), log: log,
		engine: engine.New(log, dir), cfg: config.Default(), Emit: func(string, any) {},
	}
	own, err := s.SaveProfile(config.Profile{Type: config.ProxySOCKS5, Host: "own.example.com", Port: 1080, Group: "  Home "})
	if err != nil {
		t.Fatal(err)
	}
	if own.Group != "Home" || s.GetConfig().Profiles[0].Group != "Home" {
		t.Errorf("the group of a server: %q", own.Group)
	}

	plain, err := s.SaveProfile(config.Profile{Type: config.ProxyHTTP, Host: "plain.example.com", Port: 8080})
	if err != nil || plain.Group != config.DefaultGroup {
		t.Errorf("a server without a group: %q %v", plain.Group, err)
	}
	if err := s.DeleteProfile(plain.ID); err != nil {
		t.Fatal(err)
	}

	if _, err := s.SaveSubscription(config.Subscription{URL: "ftp://x/sub"}); err == nil {
		t.Error("an ftp:// address was accepted")
	}
	if _, err := s.SaveSubscription(config.Subscription{URL: web.URL + "/missing"}); err == nil {
		t.Error("an address that answers 404 was accepted")
	}
	if n := len(s.GetConfig().Subscriptions); n != 0 {
		t.Fatalf("%d subscriptions were kept after failing ones", n)
	}

	sub, err := s.SaveSubscription(config.Subscription{URL: web.URL + "/sub"})
	if err != nil {
		t.Fatal(err)
	}
	if sub.ID == "" || sub.Name != "127.0.0.1" || sub.UpdatedAt == 0 {
		t.Errorf("the stored subscription: %+v", sub)
	}
	servers := func() map[string]config.Profile {
		found := map[string]config.Profile{}
		for _, p := range s.GetConfig().Profiles {
			if p.Sub == sub.ID {
				found[p.Name] = p
			}
		}
		return found
	}
	first := servers()
	if len(first) != 3 || len(s.GetConfig().Profiles) != 4 {
		t.Fatalf("after adding: %+v", s.GetConfig().Profiles)
	}
	if first["A"].Group != "" {
		t.Errorf("a subscription's server has the group %q", first["A"].Group)
	}
	if s.GetConfig().ActiveID != own.ID {
		t.Error("adding a subscription changed the selected server")
	}

	// Editing one of its servers leaves it in the subscription.
	edited := first["C"]
	edited.Name, edited.Sub, edited.Group = "C renamed", "", "elsewhere"
	if _, err := s.SaveProfile(edited); err != nil {
		t.Fatal(err)
	}
	if servers()["C renamed"].ID != first["C"].ID || servers()["C renamed"].Group != "" {
		t.Error("an edited server left its subscription")
	}

	// Updating: B is selected and stays, A goes, D comes.
	if err := s.SetActive(first["B"].ID); err != nil {
		t.Fatal(err)
	}
	list = []string{list[1], "trojan://pw@d.example.com:443#D", list[2]}
	if _, err := s.UpdateSubscription(sub.ID); err != nil {
		t.Fatal(err)
	}
	second := servers()
	if len(second) != 3 || second["B"].ID != first["B"].ID || second["C"].ID != first["C"].ID || second["D"].ID == "" {
		t.Errorf("after updating: %+v", second)
	}
	if _, still := second["A"]; still {
		t.Error("a server no longer listed was kept")
	}
	if s.GetConfig().ActiveID != first["B"].ID {
		t.Error("the selected server did not stay selected")
	}

	// The selected server disappears: another one of the list takes over.
	list = list[1:]
	if _, err := s.UpdateSubscription(sub.ID); err != nil {
		t.Fatal(err)
	}
	if active := s.GetConfig().ActiveID; active != servers()["D"].ID {
		t.Errorf("selected after its server went away: %q", active)
	}

	// Renaming does not download (the list would now fail to).
	web.Close()
	renamed, err := s.SaveSubscription(config.Subscription{ID: sub.ID, Name: "Mine", URL: sub.URL})
	if err != nil || renamed.Name != "Mine" || len(servers()) != 2 {
		t.Errorf("renaming: %v %+v", err, renamed)
	}
	if _, err := s.UpdateSubscription(sub.ID); err == nil || len(servers()) != 2 {
		t.Errorf("a failed update must leave the servers alone: %v", err)
	}

	// Groups made by hand: renaming and deleting touch only their own servers.
	if _, err := s.SaveProfile(config.Profile{Type: config.ProxyHTTP, Host: "two.example.com", Port: 8080, Group: "Work"}); err != nil {
		t.Fatal(err)
	}
	if err := s.RenameGroup("Home", "House"); err != nil || s.cfg.Find(own.ID).Group != "House" {
		t.Errorf("renaming a group: %v", err)
	}
	if s.RenameGroup("Home", "x") == nil || s.DeleteGroup("Home") == nil || s.DeleteGroup("") == nil {
		t.Error("a group that does not exist was renamed or deleted")
	}
	if err := s.RenameGroup("House", ""); err != nil || s.cfg.Find(own.ID).Group != config.DefaultGroup {
		t.Errorf("renaming a group to nothing: %v", err)
	}
	if err := s.DeleteGroup("Work"); err != nil || len(servers()) != 2 || len(s.GetConfig().Profiles) != 3 {
		t.Errorf("deleting a group: %v, %d servers left", err, len(s.GetConfig().Profiles))
	}

	if err := s.DeleteSubscription(sub.ID); err != nil {
		t.Fatal(err)
	}
	cfg := s.GetConfig()
	if len(cfg.Subscriptions) != 0 || len(cfg.Profiles) != 1 || cfg.ActiveID != own.ID {
		t.Errorf("after deleting: %+v", cfg)
	}
	// And what was saved reads back the same.
	stored, err := s.store.Load()
	if err != nil || len(stored.Profiles) != 1 || len(stored.Subscriptions) != 0 {
		t.Errorf("stored: %v %+v", err, stored)
	}
}

// A download asked for over https is not continued over plain http.
func TestFetchRefusesDowngrade(t *testing.T) {
	secure, _ := http.NewRequest(http.MethodGet, "https://example.com/list", nil)
	plain, _ := http.NewRequest(http.MethodGet, "http://example.com/list", nil)
	if err := noDowngrade(plain, []*http.Request{secure}); err == nil {
		t.Error("a redirect from https to http was followed")
	}
	if err := noDowngrade(secure, []*http.Request{plain}); err != nil {
		t.Errorf("a redirect from http to https: %v", err)
	}
	if err := noDowngrade(plain, []*http.Request{plain}); err != nil {
		t.Errorf("a redirect from http to http: %v", err)
	}
}

// A server of a subscription whose settings change but whose name stays
// keeps its ID, and stays selected, rather than being replaced by another.
func TestSubscriptionServerKeepsIDByName(t *testing.T) {
	list := []string{
		"trojan://old-password@a.example.com:443#A",
		"trojan://pw@b.example.com:443#B",
		"trojan://pw@twin1.example.com:443#Twin",
		"trojan://pw@twin2.example.com:443#Twin",
	}
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(strings.Join(list, "\n")))
	}))
	defer web.Close()
	dir := t.TempDir()
	log := logx.New(50)
	s := &Service{
		store: config.NewStoreAt(filepath.Join(dir, "config.json")), log: log,
		engine: engine.New(log, dir), cfg: config.Default(), Emit: func(string, any) {},
	}
	sub, err := s.SaveSubscription(config.Subscription{URL: web.URL})
	if err != nil {
		t.Fatal(err)
	}
	byName := func() map[string][]config.Profile {
		found := map[string][]config.Profile{}
		for _, p := range s.GetConfig().Profiles {
			if p.Sub == sub.ID {
				found[p.Name] = append(found[p.Name], p)
			}
		}
		return found
	}
	before := byName()
	if err := s.SetActive(before["A"][0].ID); err != nil {
		t.Fatal(err)
	}
	// A gets a new password; the two Twins both move, so their names say
	// nothing about which is which.
	list = []string{
		"trojan://new-password@a.example.com:443#A",
		"trojan://pw@b.example.com:443#B",
		"trojan://pw@twin3.example.com:443#Twin",
		"trojan://pw@twin4.example.com:443#Twin",
	}
	if _, err := s.UpdateSubscription(sub.ID); err != nil {
		t.Fatal(err)
	}
	after := byName()
	if after["A"][0].ID != before["A"][0].ID || !strings.Contains(after["A"][0].Xray, "new-password") {
		t.Errorf("A after its password changed: %+v (was %s)", after["A"][0], before["A"][0].ID)
	}
	if s.GetConfig().ActiveID != before["A"][0].ID {
		t.Error("the selected server did not stay selected")
	}
	if after["B"][0].ID != before["B"][0].ID {
		t.Error("an unchanged server got a new ID")
	}
	for _, p := range after["Twin"] {
		for _, q := range before["Twin"] {
			if p.ID == q.ID {
				t.Errorf("a server whose name is not unique kept the ID of %s", q.Host)
			}
		}
	}
}
