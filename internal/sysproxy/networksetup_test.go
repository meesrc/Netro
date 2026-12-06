package sysproxy

import (
	"slices"
	"testing"
)

func TestParseNetworksetup(t *testing.T) {
	on := parseProxy("Enabled: Yes\nServer: proxy.example.com\nPort: 8080\nAuthenticated Proxy Enabled: 0\n")
	if on != (savedProxy{Enabled: true, Server: "proxy.example.com", Port: "8080"}) {
		t.Errorf("configured proxy: %+v", on)
	}
	off := parseProxy("Enabled: No\nServer: \nPort: 0\nAuthenticated Proxy Enabled: 0\n")
	if off != (savedProxy{Port: "0"}) {
		t.Errorf("no proxy: %+v", off)
	}
	v6 := parseProxy("Enabled: Yes\nServer: 2001:db8::1\nPort: 3128\n")
	if v6.Server != "2001:db8::1" || v6.Port != "3128" {
		t.Errorf("IPv6 server: %+v", v6)
	}

	if got := parseBypass("*.local\n169.254/16\n"); !slices.Equal(got, []string{"*.local", "169.254/16"}) {
		t.Errorf("bypass list: %q", got)
	}
	if got := parseBypass("There aren't any bypass domains set on Wi-Fi.\n"); got == nil || len(got) != 0 {
		t.Errorf("empty bypass list: %#v", got)
	}
}
