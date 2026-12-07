//go:build windows || linux || darwin

package tunnel

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// The leak guard keeps programs from going around the TUN device by binding
// their sockets to the address of a physical adapter, which Windows (and,
// it seems, macOS) then send straight out of that adapter. See
// guard_windows.go and guard_darwin.go; Linux needs none (guard_linux.go).
//
// The pure parts shared by the implementations live here, so that they are
// tested on every system.

// Destinations that stay on this machine or the local network and so reveal
// nothing to the internet. Traffic to them may use any interface.
var (
	localPrefixes4 = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("169.254.0.0/16"), // link-local
		netip.MustParsePrefix("100.64.0.0/10"),  // carrier-grade NAT, the ISP's side
		netip.MustParsePrefix("224.0.0.0/4"),    // multicast
		netip.MustParsePrefix("255.255.255.255/32"),
	}
	localPrefixes6 = []netip.Prefix{
		netip.MustParsePrefix("fe80::/10"), // link-local
		netip.MustParsePrefix("fc00::/7"),  // unique local
		netip.MustParsePrefix("ff00::/8"),  // multicast (neighbour discovery, DHCPv6)
	}
	loopbackPrefixes = []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("::1/128"),
	}
)

// pfAnchor is where the macOS rules are loaded. The stock /etc/pf.conf
// evaluates every anchor below com.apple, so nothing else has to change.
const pfAnchor = "com.apple/netro"

// pfGuardRules returns the pf rules that block, for programs not run as
// root, new connections to the internet over any interface but ifName.
// Netro runs as root in TUN mode, and so does the Xray core it starts.
// Only connections this machine opens are refused: for TCP the opening
// SYN, so that answers to connections from outside still leave.
func pfGuardRules(ifName string) string {
	var local []string
	for _, group := range [][]netip.Prefix{loopbackPrefixes, localPrefixes4, localPrefixes6} {
		for _, p := range group {
			local = append(local, p.String())
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "table <netro_local> const { %s }\n", strings.Join(local, ", "))
	fmt.Fprintf(&b, "block return out quick on ! %s proto tcp from any to ! <netro_local> flags S/SA user != 0\n", ifName)
	fmt.Fprintf(&b, "block return out quick on ! %s proto udp from any to ! <netro_local> user != 0\n", ifName)
	return b.String()
}

var pfTokenPattern = regexp.MustCompile(`Token\s*:\s*(\d+)`)

// pfToken finds the reference token in what `pfctl -E` printed. pf stays
// enabled until every token taken this way has been released (pfctl -X), so
// enabling it does not disturb another program that also uses pf.
func pfToken(output string) (string, bool) {
	m := pfTokenPattern.FindStringSubmatch(output)
	if m == nil {
		return "", false
	}
	return m[1], true
}
