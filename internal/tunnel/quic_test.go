//go:build windows || linux || darwin

package tunnel

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"

	"netro/internal/logx"
	"netro/internal/outbound"
	"netro/internal/sniff/quictest"
)

// fakeFlow is a captured UDP flow: the test plays the application.
type fakeFlow struct {
	destination M.Socksaddr
	packets     chan []byte
	closed      chan struct{}
	closeOnce   sync.Once
	mu          sync.Mutex
	deadline    time.Time
}

func (f *fakeFlow) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	f.mu.Lock()
	deadline := f.deadline
	f.mu.Unlock()
	var expired <-chan time.Time
	if !deadline.IsZero() {
		timer := time.NewTimer(time.Until(deadline))
		defer timer.Stop()
		expired = timer.C
	}
	select {
	case p := <-f.packets:
		_, err := buffer.Write(p)
		return f.destination, err
	case <-f.closed:
		return M.Socksaddr{}, io.ErrClosedPipe
	case <-expired:
		return M.Socksaddr{}, os.ErrDeadlineExceeded
	}
}

func (f *fakeFlow) WritePacket(buffer *buf.Buffer, _ M.Socksaddr) error {
	buffer.Release()
	return nil
}

func (f *fakeFlow) Close() error {
	f.closeOnce.Do(func() { close(f.closed) })
	return nil
}

func (f *fakeFlow) LocalAddr() net.Addr              { return nil }
func (f *fakeFlow) SetDeadline(time.Time) error      { return os.ErrInvalid }
func (f *fakeFlow) SetWriteDeadline(time.Time) error { return os.ErrInvalid }
func (f *fakeFlow) SetReadDeadline(t time.Time) error {
	f.mu.Lock()
	f.deadline = t
	f.mu.Unlock()
	return nil
}

// fakeUpstream records what the tunnel sends on.
type fakeUpstream struct {
	sent      chan []byte
	closed    chan struct{}
	closeOnce sync.Once
}

func (u *fakeUpstream) ReadFrom([]byte) (int, netip.AddrPort, error) {
	<-u.closed
	return 0, netip.AddrPort{}, io.EOF
}

func (u *fakeUpstream) WriteTo(p []byte, _ netip.AddrPort) (int, error) {
	u.sent <- bytes.Clone(p)
	return len(p), nil
}

func (u *fakeUpstream) SetReadDeadline(time.Time) error { return nil }

func (u *fakeUpstream) Close() error {
	u.closeOnce.Do(func() { close(u.closed) })
	return nil
}

type udpDialer struct {
	needsDomain bool
	sniffed     chan string
	up          *fakeUpstream
}

func (d *udpDialer) NeedsDomain() bool { return d.needsDomain }

func (d *udpDialer) DialNamed(context.Context, string, string, string) (net.Conn, error) {
	return nil, io.ErrUnexpectedEOF
}

func (d *udpDialer) UDPAllowed(_, _ netip.AddrPort, _ string) bool { return true }

func (d *udpDialer) TCPDirect(_, _ netip.AddrPort) bool { return false }

func (d *udpDialer) ListenPacketTo(_ context.Context, _ netip.AddrPort, sniffed string) (outbound.PacketConn, error) {
	d.sniffed <- sniffed
	return d.up, nil
}

// flow runs packets through the UDP handler and returns the name the route
// was chosen with, what reached the upstream, and how long the first packet
// took to get there.
func flow(t *testing.T, needsDomain bool, packets [][]byte) (string, [][]byte, time.Duration) {
	t.Helper()
	up := &fakeUpstream{sent: make(chan []byte, len(packets)), closed: make(chan struct{})}
	d := &udpDialer{needsDomain: needsDomain, sniffed: make(chan string, 1), up: up}
	h := &handler{ctx: context.Background(), dialer: d, log: logx.New(10)}
	destination := M.ParseSocksaddr("198.51.100.1:443")
	app := &fakeFlow{destination: destination, packets: make(chan []byte, len(packets)), closed: make(chan struct{})}
	for _, p := range packets {
		app.packets <- p
	}

	start := time.Now()
	finished := make(chan struct{})
	go func() {
		h.NewPacketConnectionEx(context.Background(), app, M.Socksaddr{}, destination, nil)
		close(finished)
	}()

	var name string
	select {
	case name = <-d.sniffed:
	case <-time.After(5 * time.Second):
		t.Fatal("the handler never opened an upstream")
	}
	var got [][]byte
	var first time.Duration
	for range packets {
		select {
		case p := <-up.sent:
			if got == nil {
				first = time.Since(start)
			}
			got = append(got, p)
		case <-time.After(5 * time.Second):
			t.Fatalf("only %d of %d packets were sent on", len(got), len(packets))
		}
	}
	app.Close()
	<-finished
	return name, got, first
}

func samePackets(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}

func TestUDPHandlerSniffsQUIC(t *testing.T) {
	flight := quictest.ClientFlight(t, "udp.example.com")
	packets := append(append([][]byte{}, flight...), []byte("what follows the handshake"))

	name, got, _ := flow(t, true, packets)
	if name != "udp.example.com" {
		t.Errorf("sniffed name = %q", name)
	}
	if !samePackets(got, packets) {
		t.Errorf("the upstream did not receive the %d packets unchanged and in order", len(packets))
	}

	// No domain rules: nothing is sniffed.
	name, got, _ = flow(t, false, packets)
	if name != "" || !samePackets(got, packets) {
		t.Errorf("without domain rules: name %q, %d packets", name, len(got))
	}
}

// Anything that is not QUIC is recognised from its first packet and must not
// be held back waiting for more.
func TestUDPHandlerDoesNotDelayOtherTraffic(t *testing.T) {
	packets := [][]byte{[]byte("a lone datagram of some other protocol")}
	name, got, took := flow(t, true, packets)
	if name != "" || !samePackets(got, packets) {
		t.Errorf("name %q, packets %q", name, got)
	}
	if took > sniffTimeout/2 {
		t.Errorf("the packet was held for %v", took)
	}
}

// When the rest of a QUIC hello never arrives, what was read is still sent
// on after the timeout, with the route chosen without a name.
func TestUDPHandlerGivesUpOnPartialHello(t *testing.T) {
	flight := quictest.ClientFlight(t, "udp.example.com")
	if len(flight) < 2 {
		t.Skip("the hello fits one datagram")
	}
	// Whichever datagram does not carry the name on its own.
	for _, d := range flight {
		name, got, took := flow(t, true, [][]byte{d})
		if !samePackets(got, [][]byte{d}) {
			t.Fatalf("the packet was not sent on")
		}
		if name == "" && took < sniffTimeout {
			t.Errorf("gave up after %v, before the timeout", took)
		}
	}
}
