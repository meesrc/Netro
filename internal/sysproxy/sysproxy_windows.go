package sysproxy

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const settingsKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

const (
	internetOptionRefresh         = 37
	internetOptionSettingsChanged = 39
)

var (
	wininet           = windows.NewLazySystemDLL("wininet.dll")
	internetSetOption = wininet.NewProc("InternetSetOptionW")
)

func set(s Settings) error {
	key, _, err := registry.CreateKey(registry.CURRENT_USER, settingsKey, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open internet settings: %w", err)
	}
	defer key.Close()
	if err := key.SetStringValue("ProxyServer", net.JoinHostPort(s.Host, s.port())); err != nil {
		return err
	}
	if err := key.SetStringValue("ProxyOverride", strings.Join(windowsBypass(s.Bypass), ";")); err != nil {
		return err
	}
	if err := key.SetDWordValue("ProxyEnable", 1); err != nil {
		return err
	}
	// A configuration script, where one is set, is consulted instead of the
	// proxy server; Restore puts it back.
	if err := key.DeleteValue("AutoConfigURL"); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	notify()
	return nil
}

// saved is the part of the Internet settings that set changes. A nil field
// is a value that did not exist.
type saved struct {
	Enable   uint64  `json:"enable"`
	Server   *string `json:"server,omitempty"`
	Override *string `json:"override,omitempty"`
	PAC      *string `json:"pac,omitempty"`
}

func snapshot(next Settings) string {
	key, err := registry.OpenKey(registry.CURRENT_USER, settingsKey, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer key.Close()
	text := func(name string) *string {
		if v, _, err := key.GetStringValue(name); err == nil {
			return &v
		}
		return nil
	}
	var s saved
	s.Enable, _, _ = key.GetIntegerValue("ProxyEnable")
	s.Server, s.Override, s.PAC = text("ProxyServer"), text("ProxyOverride"), text("AutoConfigURL")
	// Our own address, left behind by a run that did not get to clean up, is
	// not something to go back to.
	if s.Server != nil && *s.Server == net.JoinHostPort(next.Host, next.port()) {
		s.Enable = 0
	}
	// Nor is any other proxy on this machine that nothing answers for (ours
	// on a port used earlier, or a tool that has been closed): going back to
	// it would cut the user off.
	if s.Enable != 0 && s.Server != nil {
		if host, _, err := net.SplitHostPort(*s.Server); err == nil {
			if ip, err := netip.ParseAddr(host); host == "localhost" || err == nil && ip.IsLoopback() {
				conn, err := net.DialTimeout("tcp", *s.Server, 300*time.Millisecond)
				if err != nil {
					s.Enable = 0
				} else {
					conn.Close()
				}
			}
		}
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
	key, _, err := registry.CreateKey(registry.CURRENT_USER, settingsKey, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open internet settings: %w", err)
	}
	defer key.Close()
	// Off first: whatever else fails, traffic must not keep going to a port
	// nobody listens on any more.
	if err := key.SetDWordValue("ProxyEnable", 0); err != nil {
		return err
	}
	var errs []error
	for name, value := range map[string]*string{"ProxyServer": s.Server, "ProxyOverride": s.Override, "AutoConfigURL": s.PAC} {
		var err error
		if value != nil {
			err = key.SetStringValue(name, *value)
		} else if err = key.DeleteValue(name); errors.Is(err, registry.ErrNotExist) {
			err = nil
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
		}
	}
	if s.Enable != 0 && len(errs) == 0 {
		if err := key.SetDWordValue("ProxyEnable", uint32(s.Enable)); err != nil {
			errs = append(errs, err)
		}
	}
	notify()
	return errors.Join(errs...)
}

func unset() error {
	key, _, err := registry.CreateKey(registry.CURRENT_USER, settingsKey, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open internet settings: %w", err)
	}
	defer key.Close()
	if err := key.SetDWordValue("ProxyEnable", 0); err != nil {
		return err
	}
	notify()
	return nil
}

func ownedBy(host string, port int) bool {
	key, err := registry.OpenKey(registry.CURRENT_USER, settingsKey, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer key.Close()
	enabled, _, err := key.GetIntegerValue("ProxyEnable")
	if err != nil || enabled == 0 {
		return false
	}
	server, _, err := key.GetStringValue("ProxyServer")
	return err == nil && server == net.JoinHostPort(host, Settings{Port: port}.port())
}

// notify makes running applications reload the proxy configuration.
func notify() {
	_, _, _ = internetSetOption.Call(0, internetOptionSettingsChanged, 0, 0)
	_, _, _ = internetSetOption.Call(0, internetOptionRefresh, 0, 0)
}

// windowsBypass converts generic entries to the WinINet wildcard syntax,
// which has no CIDR notation: 10.0.0.0/8 becomes "10.*".
func windowsBypass(entries []string) []string {
	out := make([]string, 0, len(entries)+1)
	for _, e := range entries {
		prefix, err := netip.ParsePrefix(e)
		if err != nil { // plain host name or IP
			out = append(out, e)
			continue
		}
		if !prefix.Addr().Is4() {
			// No wildcard form exists for IPv6 ranges; a single address
			// can at least be named.
			if prefix.IsSingleIP() {
				out = append(out, prefix.Addr().String())
			}
			continue
		}
		a := prefix.Masked().Addr().As4()
		switch bits := prefix.Bits(); {
		case bits <= 8:
			// A /4 such as 224.0.0.0/4 spans several first octets.
			for i := 0; i < 1<<(8-bits); i++ {
				out = append(out, fmt.Sprintf("%d.*", int(a[0])+i))
			}
		case bits <= 16:
			// A /12 such as 172.16.0.0/12 spans several second octets.
			for i := 0; i < 1<<(16-bits); i++ {
				out = append(out, fmt.Sprintf("%d.%d.*", a[0], int(a[1])+i))
			}
		case bits <= 24:
			for i := 0; i < 1<<(24-bits); i++ {
				out = append(out, fmt.Sprintf("%d.%d.%d.*", a[0], a[1], int(a[2])+i))
			}
		default:
			// Smaller than a /24: the addresses themselves, at most 128.
			addr := prefix.Masked().Addr()
			for i := 0; i < 1<<(32-bits); i++ {
				out = append(out, addr.String())
				addr = addr.Next()
			}
		}
	}
	return append(out, "<local>")
}
