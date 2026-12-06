// Package sysproxy switches the operating system's proxy setting.
//
// The exported API is identical on every OS; each platform lives in its own
// file selected by build constraints:
//
//	sysproxy_windows.go  registry + WinINet notification
//	sysproxy_darwin.go   networksetup
//	sysproxy_linux.go    gsettings (GNOME family) and kwriteconfig (KDE)
//	sysproxy_other.go    stub that reports "unsupported"
package sysproxy

import "strconv"

// Settings is what Set applies.
type Settings struct {
	Host string
	Port int
	// Bypass holds hosts and CIDR ranges that must not use the proxy. Each
	// platform translates the entries to its own syntax.
	Bypass []string
}

func (s Settings) port() string { return strconv.Itoa(s.Port) }

// Set points the system proxy (HTTP, HTTPS and, where the OS has a separate
// knob, SOCKS) at the given address.
func Set(s Settings) error { return set(s) }

// Clear turns the system proxy off.
func Clear() error { return unset() }

// Snapshot describes the system proxy as it is now, for Restore to bring
// back once the session that is about to Set next has ended: someone who had
// a proxy (a company's, another tool's) configured before connecting expects
// to find it again afterwards. The result is text, so that it can be kept in
// a file and survive a crash. It is empty when there is nothing to tell.
func Snapshot(next Settings) string { return snapshot(next) }

// Restore puts back what Snapshot recorded. Without a snapshot it turns the
// system proxy off.
func Restore(saved string) error {
	if saved == "" {
		return unset()
	}
	return restore(saved)
}

// OwnedBy reports whether the system proxy currently points at host:port.
// It is used at startup to undo a setting left behind by a crash. Platforms
// that cannot tell return false.
func OwnedBy(host string, port int) bool { return ownedBy(host, port) }
