//go:build windows || linux || darwin

package tunnel

import (
	"context"
	"net/netip"
	"testing"

	tun "github.com/sagernet/sing-tun"

	"netro/internal/logx"
)

// Without IPv6 enabled, IPv6 is captured only to be refused: nothing may
// reach the internet over it around the proxy (WebRTC would). DNS over IPv6
// is still answered by our resolver.
func TestJudgeFlowIPv6(t *testing.T) {
	const protoICMPv6 = 58
	src4 := netip.MustParseAddrPort("172.19.0.1:50000")
	src6 := netip.MustParseAddrPort("[fdfe:dcba:9876::1]:50000")
	cases := []struct {
		ipv6    bool
		network uint8
		source  netip.AddrPort
		dest    string
		want    tun.FlowAction
	}{
		{false, protoUDP, src6, "[2001:db8::1]:3478", tun.ActionReject},
		{false, protoTCP, src6, "[2001:db8::1]:443", tun.ActionReject},
		{false, protoICMPv6, src6, "[2001:db8::1]:0", tun.ActionReject},
		{false, protoUDP, src6, "[2001:4860:4860::8888]:53", tun.ActionHijackDNS},
		{false, protoUDP, src4, "198.51.100.7:3478", tun.ActionAccept},
		{false, protoTCP, src4, "198.51.100.7:443", tun.ActionAccept},
		{false, protoUDP, src4, "[::ffff:198.51.100.7]:3478", tun.ActionAccept},
		{true, protoUDP, src6, "[2001:db8::1]:3478", tun.ActionAccept},
		{true, protoTCP, src6, "[2001:db8::1]:443", tun.ActionAccept},
	}
	for _, c := range cases {
		h := &handler{ctx: context.Background(), dialer: &udpDialer{}, log: logx.New(10), ipv6: c.ipv6}
		got := h.JudgeFlow(c.network, c.source, netip.MustParseAddrPort(c.dest), nil).Action
		if got != c.want {
			t.Errorf("ipv6=%v proto %d to %s: action %d, want %d", c.ipv6, c.network, c.dest, got, c.want)
		}
	}
}
