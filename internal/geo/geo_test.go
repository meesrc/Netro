package geo_test

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"netro/internal/geo"
	"netro/internal/geo/geotest"
)

func build(t *testing.T, when time.Time) (ip, sites []byte) {
	t.Helper()
	ip, err := geo.BuildIP(geotest.APNIC(), when)
	if err != nil {
		t.Fatal(err)
	}
	sites, err = geo.BuildSites(geotest.DLC(map[string][]string{
		"GITHUB": {"hub-test.example", "sub.hub-test.example", "full:only.exact.example", "keyword:hubkey"},
	}), when)
	if err != nil {
		t.Fatal(err)
	}
	return ip, sites
}

func TestEmbeddedData(t *testing.T) {
	info := geo.Current()
	if info.Downloaded || len(info.IPDate) != 10 || len(info.SiteDate) != 10 {
		t.Fatalf("embedded data: %+v", info)
	}
	if !slices.Equal(geo.SiteNames(), slices.Sorted(slices.Values(geo.Categories))) {
		t.Errorf("the embedded lists are not the categories of build.go; run go run ./cmd/geogen")
	}
	cn, _ := geo.Matcher("cn")
	if !cn(netip.MustParseAddr("114.114.114.114")) || cn(netip.MustParseAddr("8.8.8.8")) {
		t.Error("embedded geoip cn is wrong")
	}
}

func TestBuildAndUse(t *testing.T) {
	t.Cleanup(geo.UseEmbedded)
	when := time.Date(2031, 2, 3, 23, 0, 0, 0, time.UTC)
	ip, sites := build(t, when)

	oldCN, _ := geo.Matcher("cn")
	oldSite, _ := geo.SiteMatcher("cn")
	if err := geo.Use(ip, sites); err != nil {
		t.Fatal(err)
	}
	if info := geo.Current(); !info.Downloaded || info.IPDate != "2031-02-03" || info.SiteDate != "2031-02-03" {
		t.Errorf("after Use: %+v", info)
	}

	cn, _ := geo.Matcher("cn")
	for addr, want := range map[string]bool{
		"11.0.0.5":        true,
		"11.0.1.5":        false, // odd third octet: not allocated
		"11.9.94.200":     true,  // the last generated block
		"203.0.113.1":     true,  // a block of 768 addresses...
		"203.0.115.255":   true,  // ...ends here
		"203.0.116.0":     false,
		"2001:db8::1":     true,
		"198.51.100.1":    false, // another economy
		"114.114.114.114": false, // only in the embedded data
	} {
		if got := cn(netip.MustParseAddr(addr)); got != want {
			t.Errorf("geoip cn %s = %v, want %v", addr, got, want)
		}
	}

	site := func(list, name string) bool {
		m, ok := geo.SiteMatcher(list)
		if !ok {
			t.Fatalf("no list %q", list)
		}
		return m(name)
	}
	for _, c := range []struct {
		list, name string
		want       bool
	}{
		{"cn", "www.site7.cn-test.example", true},
		{"cn", "exact.cn-full.example", true},
		{"cn", "sub.exact.cn-full.example", false}, // a full name, not a suffix
		{"cn", "baidu.com", false},                 // only in the embedded data
		{"github", "a.hub-test.example", true},
		{"github", "only.exact.example", true},
		{"github", "xhubkeyx.example", true},
		{"github", "github.com", false},
		// A list the download lacks is answered from the embedded copy, so
		// rules that use it keep working.
		{"google", "www.google.com", true},
	} {
		if got := site(c.list, c.name); got != c.want {
			t.Errorf("geosite %s %s = %v, want %v", c.list, c.name, got, c.want)
		}
	}
	if !geo.HasSite("google") || geo.HasSite("no-such-list") {
		t.Error("the set of list names changed with the data")
	}

	// Matchers made earlier keep their data; new ones see the new data.
	if !oldCN(netip.MustParseAddr("114.114.114.114")) || !oldSite("baidu.com") {
		t.Error("a matcher made before the update changed under its holder")
	}

	geo.UseEmbedded()
	if geo.Current().Downloaded || !site("cn", "baidu.com") {
		t.Error("UseEmbedded did not restore the embedded data")
	}
}

func TestBadDataIsRefused(t *testing.T) {
	t.Cleanup(geo.UseEmbedded)
	now := time.Now()
	ip, sites := build(t, now)

	apnic := geotest.APNIC()
	if _, err := geo.BuildIP(apnic[:len(apnic)/4], now); err == nil {
		t.Error("a truncated delegation file was accepted")
	}
	if _, err := geo.BuildIP([]byte("<html>not found</html>"), now); err == nil {
		t.Error("an error page was accepted as a delegation file")
	}
	dlc := geotest.DLC(nil)
	if _, err := geo.BuildSites(dlc[:len(dlc)-7], now); err == nil {
		t.Error("a truncated domain list file was accepted")
	}
	if _, err := geo.BuildSites([]byte("<html>not found</html>"), now); err == nil {
		t.Error("an error page was accepted as a domain list file")
	}

	for name, pair := range map[string][2][]byte{
		"empty":           {nil, nil},
		"sites not gzip":  {ip, []byte("plain text")},
		"truncated sites": {ip, sites[:len(sites)/2]},
		"short ip list":   {[]byte("1.0.1.0/24\n"), sites},
		"garbage ip list": {append([]byte("not-a-prefix\n"), ip...), sites},
	} {
		if err := geo.Use(pair[0], pair[1]); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if geo.Current().Downloaded {
			t.Fatalf("%s: the data in use changed", name)
		}
	}
}
