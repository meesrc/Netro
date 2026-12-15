package outbound

import (
	"context"
	"net"
	"net/netip"
	"time"
)

// Direct connects from this machine without a proxy. In TUN mode Control
// binds its sockets to the physical interface, otherwise they would be
// captured by the tunnel again.
type Direct struct {
	Control Control
}

// DialContext opens a TCP stream to address.
func (d *Direct) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	dialer := net.Dialer{Timeout: handshakeTimeout, KeepAlive: 30 * time.Second, Control: d.Control}
	if forOtherMachine(ctx) {
		dialer.Control = refuseOwn(d.Control)
	}
	return dialer.DialContext(ctx, network, address)
}

// ListenPacket opens a UDP socket of the given address family.
func (d *Direct) ListenPacket(ctx context.Context, ipv6 bool) (PacketConn, error) {
	network := "udp4"
	if ipv6 {
		network = "udp6"
	}
	lc := net.ListenConfig{Control: d.Control}
	pc, err := lc.ListenPacket(ctx, network, "")
	if err != nil {
		return nil, err
	}
	return &directPacketConn{pc.(*net.UDPConn)}, nil
}

type directPacketConn struct{ *net.UDPConn }

func (c *directPacketConn) ReadFrom(p []byte) (int, netip.AddrPort, error) {
	n, from, err := c.UDPConn.ReadFromUDPAddrPort(p)
	return n, netip.AddrPortFrom(from.Addr().Unmap(), from.Port()), err
}

func (c *directPacketConn) WriteTo(p []byte, to netip.AddrPort) (int, error) {
	return c.UDPConn.WriteToUDPAddrPort(p, to)
}
