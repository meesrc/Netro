package config

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestParseServerList(t *testing.T) {
	list := strings.Join([]string{
		"vless://b831381d-6324-4d53-ad4f-8cda48b30811@a.example.com:443?security=tls&type=ws&path=%2Fws#A%20one",
		"",
		"# a comment",
		"trojan://pw@b.example.com:443#B",
		"tuic://id:pw@c.example.com:443#cannot",
		"socks5://user:pass@d.example.com:1080#D",
		"http://e.example.com:8080",
		"hysteria2://pw@f.example.com:8443#F",
		"nonsense",
	}, "\r\n")
	check := func(label string, body []byte) {
		t.Helper()
		profiles, skipped, err := ParseServerList(body)
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		if len(profiles) != 5 || skipped != 2 {
			t.Fatalf("%s: %d servers, %d skipped; want 5 and 2", label, len(profiles), skipped)
		}
		a, d, e := profiles[0], profiles[2], profiles[3]
		if a.Type != ProxyXray || a.Name != "A one" || a.Host != "a.example.com" || a.Port != 443 {
			t.Errorf("%s: first server: %+v", label, a)
		}
		if d.Type != ProxySOCKS5 || d.Username != "user" || d.Password != "pass" || d.Port != 1080 || d.Name != "D" {
			t.Errorf("%s: socks5 server: %+v", label, d)
		}
		if e.Type != ProxyHTTP || e.Name != "e.example.com:8080" {
			t.Errorf("%s: http server: %+v", label, e)
		}
	}
	check("plain", []byte(list))
	check("base64", []byte(base64.StdEncoding.EncodeToString([]byte(list))))
	check("base64 without padding, wrapped", []byte("\ufeff"+strings.ReplaceAll(base64.RawURLEncoding.EncodeToString([]byte(list)), "dHJvamFu", "dHJvamFu\n")))

	for _, bad := range []string{"", "proxies:\n  - name: a\n    type: vless\n", "tuic://a:b@h:1\nnonsense://x"} {
		if _, _, err := ParseServerList([]byte(bad)); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	one, _, err := ParseServerList([]byte(`{"outbounds":[{"protocol":"trojan","settings":{"servers":[{"address":"j.example.com","port":443,"password":"x"}]}}]}`))
	if err != nil || len(one) != 1 || one[0].Host != "j.example.com" {
		t.Errorf("a JSON configuration: %v %+v", err, one)
	}
}

func TestDefaultGroup(t *testing.T) {
	c := Config{
		Subscriptions: []Subscription{{ID: "s1", Name: "S"}},
		Profiles: []Profile{
			{ID: "a", Host: "a", Port: 1, Type: ProxyHTTP},                  // from before there were groups
			{ID: "b", Host: "b", Port: 1, Type: ProxyHTTP, Group: " Mine "}, // keeps its own
			{ID: "c", Host: "c", Port: 1, Type: ProxyHTTP, Sub: "s1", Group: "x"},
			{ID: "d", Host: "d", Port: 1, Type: ProxyHTTP, Sub: "gone"}, // its subscription no longer exists
		},
	}
	c.Normalize()
	for id, want := range map[string]string{"a": DefaultGroup, "b": "Mine", "c": "", "d": DefaultGroup} {
		if got := c.Find(id).Group; got != want {
			t.Errorf("group of %s = %q, want %q", id, got, want)
		}
	}
}
