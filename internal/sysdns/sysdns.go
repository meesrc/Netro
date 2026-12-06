// Package sysdns reports the DNS servers the operating system is configured
// to use (from DHCP, the router, or manual network settings).
//
// TUN mode needs them for split DNS: names that connect directly are resolved
// by the network's own resolver, queried through a socket bound to the
// physical interface. Going through the OS resolver API instead would not
// work, because its queries are captured by the tunnel.
//
// Every platform implements servers() in its own file; the shape of the
// result is identical everywhere.
package sysdns

import (
	"bufio"
	"errors"
	"net/netip"
	"strings"
)

// ErrNone means the system has no usable DNS server configured.
var ErrNone = errors.New("no usable system DNS server found")

// Servers returns the system's DNS servers in order of preference. Call it
// before the TUN device is created, while the configuration still describes
// the physical network.
//
// Loopback resolvers (systemd-resolved's 127.0.0.53, a local dnsmasq) are
// left out on purpose: they forward to an upstream through the routing
// table, which leads back into the tunnel and from there to us again.
func Servers() ([]netip.Addr, error) {
	found, err := servers()
	if err != nil {
		return nil, err
	}
	out := clean(found)
	if len(out) == 0 {
		return nil, ErrNone
	}
	return out, nil
}

var siteLocal = netip.MustParsePrefix("fec0::/10")

// clean drops addresses that cannot be queried from a bound socket, removes
// duplicates, and puts IPv4 first (the tunnel may not carry IPv6 at all).
func clean(addrs []netip.Addr) []netip.Addr {
	seen := map[netip.Addr]bool{}
	var v4, v6 []netip.Addr
	for _, a := range addrs {
		a = a.Unmap().WithZone("")
		switch {
		case !a.IsValid(), a.IsUnspecified(), a.IsLoopback(), a.IsMulticast(), a.IsLinkLocalUnicast():
			continue
		case siteLocal.Contains(a):
			// fec0:0:0:ffff::1-3 are placeholders Windows lists on adapters
			// without IPv6 DNS; nothing answers there.
			continue
		case seen[a]:
			continue
		}
		seen[a] = true
		if a.Is4() {
			v4 = append(v4, a)
		} else {
			v6 = append(v6, a)
		}
	}
	return append(v4, v6...)
}

// parseResolvConf extracts the "nameserver" entries of a resolv.conf file.
func parseResolvConf(content string) []netip.Addr {
	var out []netip.Addr
	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		if len(f) < 2 || f[0] != "nameserver" {
			continue
		}
		if a, err := netip.ParseAddr(f[1]); err == nil {
			out = append(out, a)
		}
	}
	return out
}

// parseScutil extracts the servers from the output of `scutil --dns`, whose
// resolver blocks contain lines like "  nameserver[0] : 192.168.1.1".
func parseScutil(output string) []netip.Addr {
	var out []netip.Addr
	sc := bufio.NewScanner(strings.NewReader(output))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "nameserver[") {
			continue
		}
		_, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		if a, err := netip.ParseAddr(strings.TrimSpace(value)); err == nil {
			out = append(out, a)
		}
	}
	return out
}
