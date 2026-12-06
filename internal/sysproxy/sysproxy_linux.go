package sysproxy

import (
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// Linux has no single system proxy. The two mainstream desktop families are
// handled: everything that reads GSettings (GNOME, Cinnamon, Budgie, MATE,
// Unity, ...) and KDE Plasma. At least one backend must succeed.

func set(s Settings) error {
	return apply(
		func() error { return gnomeSet(s) },
		func() error { return kdeSet(s) },
	)
}

func unset() error {
	return apply(
		func() error { return gsettings("set", "org.gnome.system.proxy", "mode", "none") },
		func() error {
			if err := kwrite("--group", "Proxy Settings", "--key", "ProxyType", "0"); err != nil {
				return err
			}
			kdeReload()
			return nil
		},
	)
}

func ownedBy(host string, port int) bool {
	return gnomeOwnedBy(host, port) || kdeOwnedBy(host, port)
}

func gnomeOwnedBy(host string, port int) bool {
	mode, ok := gget("org.gnome.system.proxy", "mode")
	if !ok || !strings.Contains(mode, "manual") {
		return false
	}
	h, _ := gget("org.gnome.system.proxy.http", "host")
	p, _ := gget("org.gnome.system.proxy.http", "port")
	return strings.Trim(h, "'") == host && p == Settings{Port: port}.port()
}

func kdeOwnedBy(host string, port int) bool {
	kind, ok := kread("ProxyType")
	if !ok || kind != "1" {
		return false
	}
	server, _ := kread("httpProxy")
	return server == fmt.Sprintf("http://%s %d", host, port)
}

// apply runs every backend, because a machine can have both (KDE with the
// GNOME libraries installed is common, and programs read one or the other),
// and succeeds if any of them did.
func apply(backends ...func() error) error {
	var errs []error
	for _, backend := range backends {
		if err := backend(); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) < len(backends) {
		return nil
	}
	return fmt.Errorf("no supported desktop proxy backend (set the proxy manually): %w", errors.Join(errs...))
}

// gget reads one GSettings value in the text form "gsettings set" accepts
// back ('manual', 8080, ['a', 'b']).
func gget(schema, key string) (string, bool) {
	out, err := exec.Command("gsettings", "get", schema, key).Output()
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(out)), true
}

// kread reads one key of the proxy settings in ~/.config/kioslaverc.
func kread(key string) (string, bool) {
	for _, tool := range []string{"kreadconfig6", "kreadconfig5"} {
		path, err := exec.LookPath(tool)
		if err != nil {
			continue
		}
		out, err := exec.Command(path, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", key).Output()
		if err != nil {
			return "", false
		}
		return strings.TrimRight(string(out), "\r\n"), true
	}
	return "", false
}

// What set overwrites, per backend.
var (
	gnomeKeys = [][2]string{
		{"org.gnome.system.proxy", "mode"},
		{"org.gnome.system.proxy", "ignore-hosts"},
		{"org.gnome.system.proxy.http", "host"},
		{"org.gnome.system.proxy.http", "port"},
		{"org.gnome.system.proxy.https", "host"},
		{"org.gnome.system.proxy.https", "port"},
		{"org.gnome.system.proxy.socks", "host"},
		{"org.gnome.system.proxy.socks", "port"},
	}
	kdeKeys = []string{"ProxyType", "httpProxy", "httpsProxy", "socksProxy", "NoProxyFor"}
)

// saved holds the values as the tools print them. A backend that is not
// there leaves its map empty.
type saved struct {
	Gnome map[string]string `json:"gnome,omitempty"` // "schema key" -> value
	KDE   map[string]string `json:"kde,omitempty"`
}

func snapshot(next Settings) string {
	s := saved{Gnome: map[string]string{}, KDE: map[string]string{}}
	for _, k := range gnomeKeys {
		if v, ok := gget(k[0], k[1]); ok {
			s.Gnome[k[0]+" "+k[1]] = v
		}
	}
	for _, k := range kdeKeys {
		if v, ok := kread(k); ok {
			s.KDE[k] = v
		}
	}
	// Our own address, left behind by a run that did not get to clean up, is
	// not something to go back to.
	if gnomeOwnedBy(next.Host, next.Port) {
		s.Gnome["org.gnome.system.proxy mode"] = "'none'"
	}
	if kdeOwnedBy(next.Host, next.Port) {
		s.KDE["ProxyType"] = "0"
	}
	if len(s.Gnome) == 0 && len(s.KDE) == 0 {
		return ""
	}
	out, err := json.Marshal(s)
	if err != nil {
		return ""
	}
	return string(out)
}

func restore(text string) error {
	var s saved
	if err := json.Unmarshal([]byte(text), &s); err != nil {
		return unset()
	}
	// Off first, as unset does: whatever fails below, traffic must not keep
	// going to a port nobody listens on any more.
	offErr := unset()
	var errs []error
	// The mode last, when the servers it refers to are back in place.
	for i := len(gnomeKeys) - 1; i >= 0; i-- {
		k := gnomeKeys[i]
		if v, ok := s.Gnome[k[0]+" "+k[1]]; ok {
			if err := gsettings("set", k[0], k[1], v); err != nil {
				errs = append(errs, err)
			}
		}
	}
	for i := len(kdeKeys) - 1; i >= 0; i-- {
		if v, ok := s.KDE[kdeKeys[i]]; ok {
			args := []string{"--group", "Proxy Settings", "--key", kdeKeys[i], v}
			if v == "" {
				// Was not set: take ours out again.
				args = []string{"--group", "Proxy Settings", "--key", kdeKeys[i], "--delete"}
			}
			if err := kwrite(args...); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if len(s.KDE) > 0 {
		kdeReload()
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return offErr
}

func gsettings(args ...string) error {
	out, err := exec.Command("gsettings", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("gsettings: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func gnomeSet(s Settings) error {
	quoted := make([]string, len(s.Bypass))
	for i, b := range s.Bypass {
		quoted[i] = "'" + b + "'"
	}
	if err := gsettings("set", "org.gnome.system.proxy", "ignore-hosts", "["+strings.Join(quoted, ", ")+"]"); err != nil {
		return err
	}
	for _, scheme := range []string{"http", "https", "socks"} {
		schema := "org.gnome.system.proxy." + scheme
		if err := gsettings("set", schema, "host", s.Host); err != nil {
			return err
		}
		if err := gsettings("set", schema, "port", s.port()); err != nil {
			return err
		}
	}
	return gsettings("set", "org.gnome.system.proxy", "mode", "manual")
}

// kwrite edits ~/.config/kioslaverc with whichever KDE tool is installed.
func kwrite(args ...string) error {
	for _, tool := range []string{"kwriteconfig6", "kwriteconfig5"} {
		path, err := exec.LookPath(tool)
		if err != nil {
			continue
		}
		out, err := exec.Command(path, append([]string{"--file", "kioslaverc"}, args...)...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s: %w: %s", tool, err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	return errors.New("kwriteconfig not found")
}

func kdeSet(s Settings) error {
	httpURL := fmt.Sprintf("http://%s %s", s.Host, s.port())
	socksURL := fmt.Sprintf("socks://%s %s", s.Host, s.port())
	steps := [][]string{
		{"--group", "Proxy Settings", "--key", "httpProxy", httpURL},
		{"--group", "Proxy Settings", "--key", "httpsProxy", httpURL},
		{"--group", "Proxy Settings", "--key", "socksProxy", socksURL},
		{"--group", "Proxy Settings", "--key", "NoProxyFor", strings.Join(s.Bypass, ",")},
		{"--group", "Proxy Settings", "--key", "ProxyType", "1"},
	}
	for _, step := range steps {
		if err := kwrite(step...); err != nil {
			return err
		}
	}
	kdeReload()
	return nil
}

// kdeReload asks running KDE applications to re-read the proxy settings.
// It is best effort: the settings are already saved.
func kdeReload() {
	_ = exec.Command("dbus-send", "--type=signal", "/KIO/Scheduler",
		"org.kde.KIO.Scheduler.reparseSlaveConfiguration", "string:").Run()
}
