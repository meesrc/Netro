package service

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"netro/internal/config"
	"netro/internal/engine"
	"netro/internal/geo"
	"netro/internal/geo/geotest"
	"netro/internal/logx"
)

func geoService(t *testing.T) (*Service, *atomic.Bool) {
	t.Helper()
	broken := &atomic.Bool{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case broken.Load():
			http.Error(w, "down for maintenance", http.StatusServiceUnavailable)
		case r.URL.Path == "/error-page":
			_, _ = w.Write([]byte("<html><body>Please enable JavaScript</body></html>"))
		case r.URL.Path == "/apnic":
			_, _ = w.Write(geotest.APNIC())
		case r.URL.Path == "/dlc.dat":
			_, _ = w.Write(geotest.DLC(nil))
		default:
			http.NotFound(w, r)
		}
	}))
	oldIP, oldSite := geoIPURLs, geoSiteURLs
	geoIPURLs, geoSiteURLs = []string{server.URL + "/apnic"}, []string{server.URL + "/dlc.dat"}
	t.Cleanup(func() {
		server.Close()
		geoIPURLs, geoSiteURLs = oldIP, oldSite
		geo.UseEmbedded()
	})

	dir := t.TempDir()
	log := logx.New(50)
	return &Service{
		store:  config.NewStoreAt(filepath.Join(dir, "config.json")),
		log:    log,
		engine: engine.New(log, dir),
		cfg:    config.Default(),
		Emit:   func(string, any) {},
		stop:   make(chan struct{}),
	}, broken
}

func inCN(addr string) bool {
	m, _ := geo.Matcher("cn")
	return m(netip.MustParseAddr(addr))
}

func TestUpdateGeoData(t *testing.T) {
	s, broken := geoService(t)
	today := time.Now().UTC().Format(time.DateOnly)

	// A failed download changes nothing and leaves nothing behind.
	broken.Store(true)
	if _, err := s.UpdateGeoData(); err == nil {
		t.Fatal("an update from a failing server succeeded")
	}
	ipPath, sitesPath := s.geoPaths()
	if _, err := os.Stat(ipPath); err == nil || geo.Current().Downloaded {
		t.Fatal("a failed update left data behind")
	}
	broken.Store(false)

	info, err := s.UpdateGeoData()
	if err != nil {
		t.Fatal(err)
	}
	if !info.Downloaded || info.IPDate != today || info.SiteDate != today || s.GetGeoData() != info {
		t.Errorf("info after update: %+v", info)
	}
	if !inCN("11.0.0.5") || inCN("114.114.114.114") {
		t.Error("the downloaded IP ranges are not in use")
	}
	for _, p := range []string{ipPath, sitesPath} {
		if fi, err := os.Stat(p); err != nil || fi.Size() == 0 {
			t.Errorf("%s was not written: %v", p, err)
		}
		if _, err := os.Stat(p + ".tmp"); err == nil {
			t.Errorf("%s.tmp was left behind", p)
		}
	}
	if filepath.Dir(ipPath) != filepath.Join(filepath.Dir(s.store.Path()), "geo") {
		t.Errorf("geo data is kept outside the data directory: %s", ipPath)
	}

	// The next start picks the downloaded copy up again.
	geo.UseEmbedded()
	s.loadGeoData()
	if !geo.Current().Downloaded || !inCN("11.0.0.5") {
		t.Error("the downloaded data was not loaded on start")
	}

	// A later failure keeps what is there.
	broken.Store(true)
	if _, err := s.UpdateGeoData(); err == nil {
		t.Fatal("an update from a failing server succeeded")
	}
	if !geo.Current().Downloaded || !inCN("11.0.0.5") {
		t.Error("a failed update discarded the data in use")
	}
}

func TestLoadGeoDataIgnoresWhatItShouldNot(t *testing.T) {
	s, _ := geoService(t)
	ipPath, sitesPath := s.geoPaths()
	if err := os.MkdirAll(filepath.Dir(ipPath), 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(when time.Time) {
		ip, err := geo.BuildIP(geotest.APNIC(), when)
		if err != nil {
			t.Fatal(err)
		}
		sites, err := geo.BuildSites(geotest.DLC(nil), when)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(ipPath, ip, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(sitesPath, sites, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// The data folder holds the copy in use: on the first start, the one
	// that came with the app.
	builtinIP, builtinSites := geo.EmbeddedFiles()
	inPlace := func(when string) {
		t.Helper()
		ip, _ := os.ReadFile(ipPath)
		sites, _ := os.ReadFile(sitesPath)
		if !bytes.Equal(ip, builtinIP) || !bytes.Equal(sites, builtinSites) {
			t.Errorf("%s: the data folder does not hold the copy that came with the app", when)
		}
		if geo.Current().Downloaded {
			t.Errorf("%s: not using the copy that came with the app", when)
		}
	}
	s.loadGeoData()
	inPlace("first start")
	s.loadGeoData()
	inPlace("second start")

	// Older than what the app carries: an upgrade brought newer data.
	write(time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC))
	s.loadGeoData()
	inPlace("after an upgrade")

	// Damaged on disk.
	write(time.Now().AddDate(1, 0, 0))
	if err := os.WriteFile(sitesPath, []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.loadGeoData()
	inPlace("damaged files")

	// Intact and newer.
	write(time.Now().AddDate(1, 0, 0))
	s.loadGeoData()
	if !geo.Current().Downloaded {
		t.Error("valid newer data was not loaded")
	}
}

func TestGeoDataAge(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	if age := geoDataAge(geo.Info{IPDate: "2026-12-19", SiteDate: "2026-12-10"}, now); age < geoMaxAge {
		t.Errorf("age %v: the older file decides", age)
	}
	if age := geoDataAge(geo.Info{IPDate: "2026-12-19", SiteDate: "2026-12-18"}, now); age >= geoMaxAge {
		t.Errorf("age %v for fresh data", age)
	}
	if age := geoDataAge(geo.Info{}, now); age < geoMaxAge {
		t.Errorf("age %v for data without a date", age)
	}
}

func logged(s *Service, text string) bool {
	for _, e := range s.log.Entries() {
		if strings.Contains(e.Message, text) {
			return true
		}
	}
	return false
}

func TestGeoDataFallsBackToMirrors(t *testing.T) {
	s, _ := geoService(t)
	good := geoIPURLs[0][:strings.LastIndex(geoIPURLs[0], "/")]
	// The origin is unreachable for the IP file and answers with an error
	// page for the domain lists; the next address serves the real thing.
	geoIPURLs = []string{"http://127.0.0.1:1/apnic", good + "/missing", good + "/apnic"}
	geoSiteURLs = []string{good + "/error-page", good + "/dlc.dat"}

	info, err := s.UpdateGeoData()
	if err != nil {
		t.Fatal(err)
	}
	if !info.Downloaded || !inCN("11.0.0.5") {
		t.Error("the data from the mirrors is not in use")
	}
	if !logged(s, "IP ranges downloaded from the mirror") || !logged(s, "domain lists downloaded from the mirror") {
		t.Errorf("the log does not say that mirrors were used: %+v", s.log.Entries())
	}

	// All addresses failing is an error that names the first failure.
	geo.UseEmbedded()
	geoSiteURLs = []string{good + "/error-page", good + "/missing"}
	_, err = s.UpdateGeoData()
	if err == nil || !strings.Contains(err.Error(), "domain lists") || !strings.Contains(err.Error(), "mirrors failed as well") {
		t.Errorf("error when everything fails: %v", err)
	}
	if geo.Current().Downloaded {
		t.Error("a half-finished update was put to use")
	}
}

func TestGeoDataCustomAddress(t *testing.T) {
	s, _ := geoService(t)
	good := geoIPURLs[0][:strings.LastIndex(geoIPURLs[0], "/")]
	// The defaults are dead; the addresses from the settings are used.
	geoIPURLs, geoSiteURLs = []string{"http://127.0.0.1:1/a"}, []string{"http://127.0.0.1:1/b"}
	s.cfg.Settings.GeoIPURL, s.cfg.Settings.GeoSiteURL = good+"/apnic", good+"/dlc.dat"
	if _, err := s.UpdateGeoData(); err != nil {
		t.Fatal(err)
	}
	if !inCN("11.0.0.5") {
		t.Error("the data from the custom addresses is not in use")
	}

	// A custom address that fails is not papered over with the defaults.
	geo.UseEmbedded()
	geoIPURLs, geoSiteURLs = []string{good + "/apnic"}, []string{good + "/dlc.dat"}
	s.cfg.Settings.GeoSiteURL = good + "/missing"
	if _, err := s.UpdateGeoData(); err == nil || geo.Current().Downloaded {
		t.Errorf("a failing custom address fell back to the defaults (err %v)", err)
	}
	for _, bad := range []string{"ftp://example.com/dlc.dat", "example.com/dlc.dat", "file:///etc/passwd"} {
		s.cfg.Settings.GeoSiteURL = bad
		if _, err := s.UpdateGeoData(); err == nil || !strings.Contains(err.Error(), "not an http(s) address") {
			t.Errorf("address %q: %v", bad, err)
		}
	}
}
