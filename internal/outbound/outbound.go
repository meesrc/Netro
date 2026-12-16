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
	// Resolve, when set, finds the addresses of a host name in Address
	// (instead of the system, which in TUN mode would ask through the
	// tunnel, that is through this very server). The addresses are kept for
	// a while, and looked up again when none of them can be reached any more:
	// a server whose address changes is followed without reconnecting.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	addrs   *addrCache
}

// addrCache holds the addresses last found for the server.
type addrCache struct {
	mu    sync.Mutex
	addrs []netip.Addr
	found time.Time
}

// addrsFor is how long the addresses found for a server are used before
// they are looked up again.
const addrsFor = 5 * time.Minute

func (c *addrCache) get() []netip.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	if time.Since(c.found) > addrsFor {
		return nil
	}
	return c.addrs
}

func (c *addrCache) set(addrs []netip.Addr) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.addrs, c.found = addrs, time.Now()
}

// New builds the Dialer for a profile. address overrides the profile's
// host:port when non-empty (used to pin a pre-resolved IP).
func New(p config.Profile, address string, control Control) (Dialer, error) {
	return NewVia(p, address, control, nil)
}

// NewVia is New for a proxy that is reached through another one (nil: directly).
func NewVia(p config.Profile, address string, control Control, via Dialer) (Dialer, error) {
	return NewServer(p, Server{Address: address, Control: control, Via: via})
}

// NewServer builds the Dialer for a profile reached as srv says; the
// address and credentials come from the profile where srv leaves them out.
func NewServer(p config.Profile, srv Server) (Dialer, error) {
	if srv.Address == "" {
		srv.Address = net.JoinHostPort(p.Host, strconv.Itoa(p.Port))
	}
	srv.Username, srv.Password = p.Username, p.Password
	if srv.Resolve != nil {
		srv.addrs = &addrCache{}
	}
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
	host, port, err := net.SplitHostPort(address)
	if s.Resolve == nil || err != nil {
		return d.DialContext(ctx, network, address)
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return d.DialContext(ctx, network, address)
	}
	addrs := s.addrs.get()
	cached := len(addrs) > 0
	for {
		if len(addrs) == 0 {
			found, err := s.Resolve(ctx, host)
			if err != nil {
				return nil, fmt.Errorf("resolve %s: %w", host, err)
			}
			if len(found) == 0 {
				return nil, fmt.Errorf("resolve %s: no address", host)
			}
			s.addrs.set(found)
			addrs = found
		}
		var errs []error
		for _, a := range addrs {
			conn, err := d.DialContext(ctx, network, net.JoinHostPort(a.String(), port))
			if err == nil {
				return conn, nil
			}
			errs = append(errs, err)
			if ctx.Err() != nil {
				break
			}
		}
		// None of the addresses kept answers: the server may have moved.
		if !cached || ctx.Err() != nil {
			return nil, errors.Join(errs...)
		}
		s.addrs.set(nil)
		addrs, cached = nil, false
	}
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
