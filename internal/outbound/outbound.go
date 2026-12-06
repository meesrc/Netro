// Package outbound implements the client side of the upstream proxy
// protocols (SOCKS5 and HTTP CONNECT). It contains no OS-specific code: the
// only platform hook is the optional Control function, which the TUN layer
// supplies to bind sockets to the physical network interface.
package outbound

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"syscall"
	"time"

	"netro/internal/config"
)

// ErrUDPUnsupported is returned by proxies that cannot relay UDP.
var ErrUDPUnsupported = errors.New("the upstream proxy does not support UDP")

const handshakeTimeout = 10 * time.Second

// Control is invoked on every outgoing socket before it connects.
type Control = func(network, address string, c syscall.RawConn) error

// PacketConn is a UDP association relayed through a proxy.
type PacketConn interface {
	ReadFrom(p []byte) (n int, from netip.AddrPort, err error)
	WriteTo(p []byte, to netip.AddrPort) (n int, err error)
	SetReadDeadline(t time.Time) error
	Close() error
}

// Dialer opens connections through an upstream proxy.
type Dialer interface {
	// DialContext opens a TCP stream to address ("host:port"). Domain names
	// are passed to the proxy unresolved, so DNS happens remotely.
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
	// ListenPacket opens a UDP association, or returns ErrUDPUnsupported.
	ListenPacket(ctx context.Context) (PacketConn, error)
	// SupportsUDP reports whether ListenPacket can succeed.
	SupportsUDP() bool
}

// Server describes how to reach the upstream proxy.
type Server struct {
	// Address is "host:port" of the proxy. When TUN mode is active the host
	// must already be an IP literal, otherwise resolving it would loop
	// through the tunnel.
	Address  string
	Username string
	Password string
	// Control is applied to every socket opened towards the proxy.
	Control Control
	// Via, when set, is the proxy through which this one is reached: the
	// previous server of a chain. Only TCP can be carried that way.
	Via Dialer
}

// New builds the Dialer for a profile. address overrides the profile's
// host:port when non-empty (used to pin a pre-resolved IP).
func New(p config.Profile, address string, control Control) (Dialer, error) {
	return NewVia(p, address, control, nil)
}

// NewVia is New for a proxy that is reached through another one (nil: directly).
func NewVia(p config.Profile, address string, control Control, via Dialer) (Dialer, error) {
	if address == "" {
		address = net.JoinHostPort(p.Host, strconv.Itoa(p.Port))
	}
	srv := Server{Address: address, Username: p.Username, Password: p.Password, Control: control, Via: via}
	switch p.Type {
	case config.ProxySOCKS5:
		return &SOCKS5{Server: srv}, nil
	case config.ProxyHTTP:
		return &HTTP{Server: srv}, nil
	default:
		return nil, fmt.Errorf("unsupported proxy type %q", p.Type)
	}
}

// dial opens a raw socket to the proxy server itself.
func (s *Server) dial(ctx context.Context, network, address string) (net.Conn, error) {
	if s.Via != nil {
		if network != "tcp" {
			return nil, ErrUDPUnsupported
		}
		return s.Via.DialContext(ctx, network, address)
	}
	d := net.Dialer{Timeout: handshakeTimeout, KeepAlive: 30 * time.Second, Control: s.Control}
	return d.DialContext(ctx, network, address)
}

// withDeadline bounds a protocol handshake by ctx and handshakeTimeout, and
// makes ctx cancellation interrupt blocked I/O. The returned function must be
// called when the handshake finishes; it clears the deadline.
func withDeadline(ctx context.Context, conn net.Conn) (done func()) {
	deadline := time.Now().Add(handshakeTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	// The handshake can finish at the very moment ctx ends. Whichever of the
	// two comes second must not leave the connection with a deadline in the
	// past, so they take turns.
	var mu sync.Mutex
	finished := false
	stop := context.AfterFunc(ctx, func() {
		mu.Lock()
		defer mu.Unlock()
		if !finished {
			_ = conn.SetDeadline(time.Unix(1, 0))
		}
	})
	return func() {
		stop()
		mu.Lock()
		defer mu.Unlock()
		finished = true
		_ = conn.SetDeadline(time.Time{})
	}
}

// splitHostPort parses "host:port" into its parts with a numeric port.
func splitHostPort(address string) (host string, port uint16, err error) {
	h, p, err := net.SplitHostPort(address)
	if err != nil {
		return "", 0, err
	}
	n, err := strconv.ParseUint(p, 10, 16)
	if err != nil {
		return "", 0, fmt.Errorf("invalid port %q", p)
	}
	return h, uint16(n), nil
}

// TCPOnly returns d without its UDP: for a way out that cannot carry it,
// such as a chain of servers.
func TCPOnly(d Dialer) Dialer { return tcpOnly{d} }

type tcpOnly struct{ Dialer }

func (tcpOnly) SupportsUDP() bool                                { return false }
func (tcpOnly) ListenPacket(context.Context) (PacketConn, error) { return nil, ErrUDPUnsupported }
