package sysproxy

import (
	"os"
	"slices"
	"testing"

	"golang.org/x/sys/windows/registry"
)

func TestWindowsBypass(t *testing.T) {
	got := windowsBypass([]string{"localhost", "127.0.0.0/8", "::1", "172.16.0.0/12", "192.168.0.0/16", "10.1.2.0/24"})
	for _, want := range []string{"localhost", "127.*", "::1", "172.16.*", "172.31.*", "192.168.*", "10.1.2.*", "<local>"} {
		if !slices.Contains(got, want) {
			t.Errorf("missing %q in %v", want, got)
		}
	}
	if slices.Contains(got, "172.32.*") || slices.Contains(got, "172.15.*") {
		t.Errorf("/12 expanded past its range: %v", got)
	}
}

func TestWindowsBypassOddSizes(t *testing.T) {
	got := windowsBypass([]string{"224.0.0.0/4", "192.168.1.8/30", "fd00::/8", "::1/128", "2001:db8::5"})
	want := []string{"224.*", "239.*", "192.168.1.8", "192.168.1.11", "::1", "2001:db8::5", "<local>"}
	for _, w := range want {
		if !slices.Contains(got, w) {
			t.Errorf("missing %q in %v", w, got)
		}
	}
	if slices.Contains(got, "240.*") || slices.Contains(got, "192.168.1.12") || len(got) != 16+4+2+1 {
		t.Errorf("unexpected entries: %v", got)
	}
}

// Changes the real system proxy of the user running the tests, and puts it
// back; run it on purpose: NETRO_TEST_SYSPROXY=1 go test ./internal/sysproxy
func TestWindowsRestoresWhatWasThere(t *testing.T) {
	if os.Getenv("NETRO_TEST_SYSPROXY") == "" {
		t.Skip("set NETRO_TEST_SYSPROXY=1 to run")
	}
	next := Settings{Host: "127.0.0.1", Port: 17999, Bypass: []string{"localhost"}}
	original := Snapshot(next)
	defer func() {
		if err := Restore(original); err != nil {
			t.Errorf("putting the real settings back: %v", err)
		}
	}()

	key, _, err := registry.CreateKey(registry.CURRENT_USER, settingsKey, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Close()
	read := func() (uint64, string, string, string) {
		enable, _, _ := key.GetIntegerValue("ProxyEnable")
		server, _, _ := key.GetStringValue("ProxyServer")
		override, _, _ := key.GetStringValue("ProxyOverride")
		pac, _, _ := key.GetStringValue("AutoConfigURL")
		return enable, server, override, pac
	}

	// Somebody's existing configuration: a proxy and a script.
	_ = key.SetDWordValue("ProxyEnable", 1)
	_ = key.SetStringValue("ProxyServer", "corp.example:8080")
	_ = key.SetStringValue("ProxyOverride", "*.corp.example")
	_ = key.SetStringValue("AutoConfigURL", "http://pac.example/proxy.pac")

	before := Snapshot(next)
	if err := Set(next); err != nil {
		t.Fatal(err)
	}
	if enable, server, _, pac := read(); enable != 1 || server != "127.0.0.1:17999" || pac != "" || !OwnedBy("127.0.0.1", 17999) {
		t.Errorf("while set: enable %d, server %q, script %q", enable, server, pac)
	}
	if err := Restore(before); err != nil {
		t.Fatal(err)
	}
	if enable, server, override, pac := read(); enable != 1 || server != "corp.example:8080" || override != "*.corp.example" || pac != "http://pac.example/proxy.pac" {
		t.Errorf("after restore: enable %d, server %q, override %q, script %q", enable, server, override, pac)
	}

	// No proxy before: off again afterwards, nothing of ours left enabled.
	_ = key.SetDWordValue("ProxyEnable", 0)
	_ = key.DeleteValue("AutoConfigURL")
	before = Snapshot(next)
	_ = Set(next)
	if err := Restore(before); err != nil {
		t.Fatal(err)
	}
	if enable, server, _, pac := read(); enable != 0 || server != "corp.example:8080" || pac != "" {
		t.Errorf("after restoring \"off\": enable %d, server %q, script %q", enable, server, pac)
	}

	// Our own address left enabled by a crash is not gone back to.
	_ = Set(next)
	before = Snapshot(next)
	_ = Set(next)
	_ = Restore(before)
	if enable, _, _, _ := read(); enable != 0 {
		t.Error("a stale setting of our own was restored as enabled")
	}
	// Without a snapshot: plain off.
	_ = Set(next)
	if err := Restore(""); err != nil || OwnedBy("127.0.0.1", 17999) {
		t.Errorf("restore without a snapshot: %v", err)
	}
}
