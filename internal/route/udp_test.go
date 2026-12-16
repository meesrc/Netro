package route

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	"netro/internal/config"
	"netro/internal/outbound"
	"netro/internal/sniff"
	"netro/internal/sniff/quictest"
)

// udpProxy is an upstream with UDP: every association records what is sent
// through it and answers each datagram with itself, from its destination.
type udpProxy struct {
	noUDP bool

	mu     sync.Mutex
	opened int
	conns  []*udpAssociation
}

func (p *udpProxy) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, errProxyUsed
}

func (p *udpProxy) SupportsUDP() bool { return !p.noUDP }

func (p *udpProxy) ListenPacket(context.Context) (outbound.PacketConn, error) {
	if p.noUDP {
		return nil, outbound.ErrUDPUnsupported
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	c := &udpAssociation{echo: make(chan udpPacket, 16), done: make(chan struct{})}
	p.opened++
	p.conns = append(p.conns, c)
	return c, nil
}

// sent lists the destinations of everything sent through the proxy.
func (p *udpProxy) sent() []netip.AddrPort {
	p.mu.Lock()
	defer p.mu.Unlock()
	var all []netip.AddrPort
	for _, c := range p.conns {
		c.mu.Lock()
		all = append(all, c.sent...)
		c.mu.Unlock()
	}
	return all
}

type udpAssociation struct {
	mu   sync.Mutex
	sent []netip.AddrPort
	echo chan udpPacket
	once sync.Once
	done chan struct{}
}

func (c *udpAssociation) ReadFrom(p []byte) (int, netip.AddrPort, error) {
	select {
	case pkt := <-c.echo:
		return copy(p, pkt.data), pkt.from, nil
	case <-c.done:
		return 0, netip.AddrPort{}, net.ErrClosed
	}
}

func (c *udpAssociation) WriteTo(p []byte, to netip.AddrPort) (int, error) {
	select {
	case <-c.done:
		return 0, net.ErrClosed
	default:
	}
	c.mu.Lock()
	c.sent = append(c.sent, to)
	c.mu.Unlock()
	c.echo <- udpPacket{data: append([]byte(nil), p...), from: to}
	return len(p), nil
}

func (c *udpAssociation) SetReadDeadline(time.Time) error { return nil }

func (c *udpAssociation) Close() error {
	c.once.Do(func() { close(c.done) })
	return nil
}

// udpEcho is a real UDP server on loopback that answers every datagram with
// itself and remembers what it got.
type udpEcho struct {
	addr netip.AddrPort
	mu   sync.Mutex
	got  []string
}

func newUDPEcho(t *testing.T, network, address string) *udpEcho {
	t.Helper()
	pc, err := net.ListenPacket(network, address)
	if err != nil {
		t.Skipf("no %s on this machine: %v", network, err)
	}
	t.Cleanup(func() { pc.Close() })
	e := &udpEcho{addr: pc.LocalAddr().(*net.UDPAddr).AddrPort()}
	e.addr = netip.AddrPortFrom(e.addr.Addr().Unmap(), e.addr.Port())
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			e.mu.Lock()
			e.got = append(e.got, string(buf[:n]))
			e.mu.Unlock()
			_, _ = pc.WriteTo(buf[:n], from)
		}
	}()
	return e
}

func (e *udpEcho) received() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.got...)
}

// countingDirect is a Direct whose sockets are counted.
func countingDirect(n *int, mu *sync.Mutex) *outbound.Direct {
	return &outbound.Direct{Control: func(string, string, syscall.RawConn) error {
		mu.Lock()
		*n++
		mu.Unlock()
		return nil
	}}
}

func udpRouter(t *testing.T) *Router {
	t.Helper()
	r, err := New(config.RuleSet{Name: "t", Default: config.ActionProxy, Rules: []config.Rule{
		{Type: "domain-suffix", Value: "blocked.example", Action: "block"},
		{Type: "ip-cidr", Value: "127.0.0.0/8", Action: "direct"},
		{Type: "ip-cidr", Value: "::1/128", Action: "direct"},
		{Type: "ip-cidr", Value: "203.0.113.0/24", Action: "block"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// exchange sends payload to to and waits for the answer.
func exchange(t *testing.T, pc outbound.PacketConn, payload string, to netip.AddrPort) {
	t.Helper()
	if n, err := pc.WriteTo([]byte(payload), to); err != nil || n != len(payload) {
		t.Fatalf("WriteTo %s = %d, %v", to, n, err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 2048)
	n, from, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("no answer from %s: %v", to, err)
	}
	if string(buf[:n]) != payload || from != to {
		t.Fatalf("answer %q from %s, want %q from %s", buf[:n], from, payload, to)
	}
}

// expectSilence checks that nothing comes back within a short while.
func expectSilence(t *testing.T, pc outbound.PacketConn) {
	t.Helper()
	_ = pc.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	buf := make([]byte, 2048)
	if n, from, err := pc.ReadFrom(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("unexpected answer %q from %s (%v)", buf[:n], from, err)
	}
}

// One socket, several destinations: each is routed on its own. This is what
// keeps WebRTC from learning the real address through a flow that began
// with a direct destination.
func TestUDPFlowRoutesEachDestination(t *testing.T) {
	stun := netip.MustParseAddrPort("198.51.100.7:3478")

	t.Run("direct first", func(t *testing.T) {
		echo := newUDPEcho(t, "udp4", "127.0.0.1:0")
		proxy := &udpProxy{}
		var sockets int
		var mu sync.Mutex
		d := NewDialer(udpRouter(t), proxy, countingDirect(&sockets, &mu))
		pc, err := d.ListenPacketTo(context.Background(), echo.addr, "")
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()

		exchange(t, pc, "lan", echo.addr)
		exchange(t, pc, "stun", stun)
		// Blocked: dropped without an error, and sent nowhere.
		if n, err := pc.WriteTo([]byte("blocked"), netip.MustParseAddrPort("203.0.113.9:3478")); err != nil || n != 7 {
			t.Fatalf("blocked destination: %d, %v", n, err)
		}
		expectSilence(t, pc)

		if got := proxy.sent(); len(got) != 1 || got[0] != stun {
			t.Errorf("sent through the proxy: %v, want only %s", got, stun)
		}
		if got := echo.received(); len(got) != 1 || got[0] != "lan" {
			t.Errorf("sent directly: %q, want only \"lan\"", got)
		}
		mu.Lock()
		defer mu.Unlock()
		if sockets != 1 {
			t.Errorf("%d direct sockets, want 1", sockets)
		}
	})

	t.Run("proxy first", func(t *testing.T) {
		echo := newUDPEcho(t, "udp4", "127.0.0.1:0")
		proxy := &udpProxy{}
		d := NewDialer(udpRouter(t), proxy, &outbound.Direct{})
		pc, err := d.ListenPacketTo(context.Background(), stun, "")
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()

		exchange(t, pc, "stun", stun)
		exchange(t, pc, "lan", echo.addr)
		exchange(t, pc, "stun again", stun)
		if got := proxy.sent(); len(got) != 2 || got[0] != stun || got[1] != stun {
			t.Errorf("sent through the proxy: %v", got)
		}
		if proxy.opened != 1 {
			t.Errorf("%d associations, want 1", proxy.opened)
		}
		if got := echo.received(); len(got) != 1 || got[0] != "lan" {
			t.Errorf("sent directly: %q, want only \"lan\"", got)
		}
	})

	t.Run("IPv6 destination", func(t *testing.T) {
		echo4 := newUDPEcho(t, "udp4", "127.0.0.1:0")
		echo6 := newUDPEcho(t, "udp6", "[::1]:0")
		d := NewDialer(udpRouter(t), &udpProxy{}, &outbound.Direct{})
		pc, err := d.ListenPacketTo(context.Background(), echo4.addr, "")
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		// The direct socket of the first destination is IPv4 only.
		exchange(t, pc, "v4", echo4.addr)
		exchange(t, pc, "v6", echo6.addr)
	})

	t.Run("proxy without UDP", func(t *testing.T) {
		echo := newUDPEcho(t, "udp4", "127.0.0.1:0")
		d := NewDialer(udpRouter(t), &udpProxy{noUDP: true}, &outbound.Direct{})
		if _, err := d.ListenPacketTo(context.Background(), stun, ""); !errors.Is(err, outbound.ErrUDPUnsupported) {
			t.Fatalf("flow to a proxied destination: %v", err)
		}
		pc, err := d.ListenPacketTo(context.Background(), echo.addr, "")
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		// Never sent directly instead: dropped, and the flow carries on.
		if _, err := pc.WriteTo([]byte("stun"), stun); err != nil {
			t.Fatal(err)
		}
		exchange(t, pc, "lan", echo.addr)
		if got := echo.received(); len(got) != 1 || got[0] != "lan" {
			t.Errorf("sent directly: %q, want only \"lan\"", got)
		}
	})

	t.Run("blocked first", func(t *testing.T) {
		d := NewDialer(udpRouter(t), &udpProxy{}, &outbound.Direct{})
		if _, err := d.ListenPacketTo(context.Background(), netip.MustParseAddrPort("203.0.113.9:3478"), ""); !errors.Is(err, ErrBlocked) {
			t.Fatalf("got %v", err)
		}
	})
}

// A QUIC handshake to a later destination names its site, and domain rules
// apply to it as they do to the first one.
func TestUDPFlowSniffsLaterDestinations(t *testing.T) {
	flight := quictest.ClientFlight(t, "www.blocked.example")
	var q sniff.QUIC
	if name, done := q.Add(flight[0]); !done || name != "www.blocked.example" {
		t.Skip("the client's hello does not fit in its first datagram")
	}
	echo := newUDPEcho(t, "udp4", "127.0.0.1:0")
	proxy := &udpProxy{}
	d := NewDialer(udpRouter(t), proxy, &outbound.Direct{})
	pc, err := d.ListenPacketTo(context.Background(), echo.addr, "")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if _, err := pc.WriteTo(flight[0], netip.MustParseAddrPort("198.51.100.20:443")); err != nil {
		t.Fatal(err)
	}
	if got := proxy.sent(); len(got) != 0 {
		t.Errorf("blocked site sent through the proxy: %v", got)
	}
}

// A way that breaks (the proxy ended the association) is opened again by
// the next packet that needs it; the rest of the flow is unaffected.
func TestUDPFlowReopensBrokenWay(t *testing.T) {
	stun := netip.MustParseAddrPort("198.51.100.7:3478")
	echo := newUDPEcho(t, "udp4", "127.0.0.1:0")
	proxy := &udpProxy{}
	d := NewDialer(udpRouter(t), proxy, &outbound.Direct{})
	pc, err := d.ListenPacketTo(context.Background(), stun, "")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	exchange(t, pc, "one", stun)
	proxy.mu.Lock()
	proxy.conns[0].Close()
	proxy.mu.Unlock()
	// The reader notices; until it does, packets may go to the dead one.
	deadline := time.Now().Add(5 * time.Second)
	for {
		f := pc.(*udpFlow)
		f.mu.Lock()
		gone := f.ways[wayProxy].pc == nil
		f.mu.Unlock()
		if gone {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("broken association not noticed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	exchange(t, pc, "two", stun)
	exchange(t, pc, "lan", echo.addr)
	if proxy.opened != 2 {
		t.Errorf("%d associations, want 2", proxy.opened)
	}
}

func TestUDPFlowDeadlineAndClose(t *testing.T) {
	echo := newUDPEcho(t, "udp4", "127.0.0.1:0")
	d := NewDialer(udpRouter(t), &udpProxy{}, &outbound.Direct{})
	pc, err := d.ListenPacketTo(context.Background(), echo.addr, "")
	if err != nil {
		t.Fatal(err)
	}
	expectSilence(t, pc)

	// Moving the deadline wakes a blocked reader.
	_ = pc.SetReadDeadline(time.Time{})
	result := make(chan error, 1)
	go func() {
		_, _, err := pc.ReadFrom(make([]byte, 16))
		result <- err
	}()
	time.Sleep(50 * time.Millisecond)
	_ = pc.SetReadDeadline(time.Now())
	select {
	case err := <-result:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reader not woken by the new deadline")
	}

	pc.Close()
	if _, err := pc.WriteTo([]byte("x"), echo.addr); err == nil {
		t.Error("write after Close succeeded")
	}
	if _, _, err := pc.ReadFrom(make([]byte, 16)); !errors.Is(err, net.ErrClosed) {
		t.Errorf("read after Close: %v", err)
	}
}

// slowProxy is a udpProxy whose associations take a while to open.
type slowProxy struct {
	udpProxy
	wait chan struct{}
}

func (p *slowProxy) ListenPacket(ctx context.Context) (outbound.PacketConn, error) {
	select {
	case <-p.wait:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return p.udpProxy.ListenPacket(ctx)
}

// A way out that is slow to open holds up neither the other ways of the
// flow nor its own packets, which go out once it is open.
func TestUDPFlowSlowWayDoesNotStallOthers(t *testing.T) {
	stun := netip.MustParseAddrPort("198.51.100.7:3478")
	echo := newUDPEcho(t, "udp4", "127.0.0.1:0")
	proxy := &slowProxy{wait: make(chan struct{})}
	d := NewDialer(udpRouter(t), proxy, &outbound.Direct{})
	pc, err := d.ListenPacketTo(context.Background(), echo.addr, "")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	start := time.Now()
	if _, err := pc.WriteTo([]byte("stun"), stun); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > time.Second {
		t.Fatalf("a write for a way being opened took %v", took)
	}
	exchange(t, pc, "lan", echo.addr) // not held up
	close(proxy.wait)
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 64)
	n, from, err := pc.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "stun" || from != stun {
		t.Fatalf("the packet that waited: %q from %s, %v", buf[:n], from, err)
	}
}

// brokenAssociation fails every write and never fails a read: what a socket
// on a network that has gone can look like.
type brokenAssociation struct{ udpAssociation }

func (c *brokenAssociation) WriteTo([]byte, netip.AddrPort) (int, error) {
	return 0, errors.New("network is unreachable")
}

type breakingProxy struct {
	udpProxy
	broken bool
}

func (p *breakingProxy) ListenPacket(ctx context.Context) (outbound.PacketConn, error) {
	p.mu.Lock()
	broken := !p.broken
	p.broken = true
	p.mu.Unlock()
	if broken {
		p.mu.Lock()
		p.opened++
		p.mu.Unlock()
		return &brokenAssociation{udpAssociation{echo: make(chan udpPacket, 16), done: make(chan struct{})}}, nil
	}
	return p.udpProxy.ListenPacket(ctx)
}

// A way whose writes keep failing is given up and opened again.
func TestUDPFlowReplacesWayThatFailsWrites(t *testing.T) {
	stun := netip.MustParseAddrPort("198.51.100.7:3478")
	proxy := &breakingProxy{}
	d := NewDialer(udpRouter(t), proxy, &outbound.Direct{})
	pc, err := d.ListenPacketTo(context.Background(), stun, "")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	for range udpWriteFailures {
		if _, err := pc.WriteTo([]byte("lost"), stun); err != nil {
			t.Fatal(err)
		}
	}
	exchange(t, pc, "again", stun)
	if proxy.opened != 2 {
		t.Errorf("%d associations, want 2", proxy.opened)
	}
}

// A name that is sent directly is dialled as the name, so every address it
// has is tried, not only the one the rules looked at ("localhost" is looked
// at as 127.0.0.1; here only ::1 answers).
func TestDirectNameTriesEveryAddress(t *testing.T) {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	if addrs, err := net.DefaultResolver.LookupNetIP(context.Background(), "ip", "localhost"); err != nil || len(addrs) < 2 {
		t.Skipf("localhost does not have both addresses here: %v %v", addrs, err)
	}
	d := NewDialer(udpRouter(t), &udpProxy{}, &outbound.Direct{})
	port := ln.Addr().(*net.TCPAddr).Port
	conn, err := d.DialContext(context.Background(), "tcp", net.JoinHostPort("localhost", strconv.Itoa(port)))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	conn.Close()
}
