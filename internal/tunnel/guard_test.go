//go:build windows || linux || darwin

package tunnel

import (
	"strings"
	"testing"
)

func TestPFGuardRules(t *testing.T) {
	rules := pfGuardRules("utun7")
	want := `table <netro_local> const { 127.0.0.0/8, ::1/128, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 100.64.0.0/10, 224.0.0.0/4, 255.255.255.255/32, fe80::/10, fc00::/7, ff00::/8 }
block return out quick on ! utun7 proto tcp from any to ! <netro_local> flags S/SA user != 0
block return out quick on ! utun7 proto udp from any to ! <netro_local> user != 0
`
	if rules != want {
		t.Errorf("rules:\n%s\nwant:\n%s", rules, want)
	}
	// A negated list would be expanded by pf into one rule per element,
	// each matching what the others exclude: the exceptions must be a table.
	if strings.Contains(rules, "! {") {
		t.Error("negated list in the rules")
	}
}

func TestPFToken(t *testing.T) {
	for output, want := range map[string]string{
		"No ALTQ support in kernel\nALTQ related functions disabled\npf enabled\nToken : 9761394716480131071\n": "9761394716480131071",
		"pf already enabled\nToken : 42\n": "42",
		"Token:7\n":                        "7",
	} {
		if got, ok := pfToken(output); !ok || got != want {
			t.Errorf("pfToken(%q) = %q, %v; want %q", output, got, ok, want)
		}
	}
	if _, ok := pfToken("pfctl: /dev/pf: Permission denied\n"); ok {
		t.Error("token found in an error message")
	}
}
