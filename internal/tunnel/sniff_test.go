//go:build windows || linux || darwin

package tunnel

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"

	"netro/internal/logx"
	"netro/internal/outbound"
)

// recordingDialer stands in for the routing layer: it notes what the tunnel
// asked for and hands back one end of a pipe as the "upstream".
type recordingDialer struct {
	needsDomain bool
	sniffed     chan string
	upstream    chan net.Conn
}

func (d *recordingDialer) NeedsDomain() bool { return d.needsDomain }

func (d *recordingDialer) DialNamed(ctx context.Context, network, address, sniffed string) (net.Conn, error) {
	near, far := net.Pipe()
	d.sniffed <- sniffed
	d.upstream <- far
	return near, nil
}

func (d *recordingDialer) UDPAllowed(_, _ netip.AddrPort, _ string) bool { return true }

func (d *recordingDialer) TCPDirect(_, _ netip.AddrPort) bool { return false }

func (d *recordingDialer) ListenPacketTo(context.Context, netip.AddrPort, string) (outbound.PacketConn, error) {
	return nil, outbound.ErrUDPUnsupported
}

// run pushes request through the handler as a captured connection to
// destination and returns the sniffed name and what the upstream received.
func run(t *testing.T, needsDomain bool, destination string, request []byte) (string, []byte) {
	t.Helper()
	d := &recordingDialer{needsDomain: needsDomain, sniffed: make(chan string, 1), upstream: make(chan net.Conn, 1)}
	h := &handler{ctx: context.Background(), dialer: d, log: logx.New(10)}

	app, captured := net.Pipe()
	go h.NewConnectionEx(context.Background(), captured, M.Socksaddr{}, M.ParseSocksaddr(destination), nil)
	go func() {
		_, _ = app.Write(request)
		app.Close()
	}()

	var name string
	select {
	case name = <-d.sniffed:
	case <-time.After(5 * time.Second):
		t.Fatal("the handler never dialed")
	}
	up := <-d.upstream
	_ = up.SetReadDeadline(time.Now().Add(5 * time.Second))
	// Exactly the request: a pipe has no half-close, so there is no EOF to wait for.
	got := make([]byte, len(request))
	n, _ := io.ReadFull(up, got)
	got = got[:n]
	up.Close()
	return name, got
}

func TestHandlerSniffsAndForwardsUnchanged(t *testing.T) {
	request := []byte("GET /path HTTP/1.1\r\nHost: sniffed.example.com\r\nAccept: */*\r\n\r\n")

	name, got := run(t, true, "198.51.100.1:80", request)
	if name != "sniffed.example.com" {
		t.Errorf("sniffed name = %q", name)
	}
	if !bytes.Equal(got, request) {
		t.Errorf("upstream received %q, want the request unchanged", got)
	}

	// Rules without domain rules: nothing to gain, so nothing is sniffed.
	name, got = run(t, false, "198.51.100.1:80", request)
	if name != "" || !bytes.Equal(got, request) {
		t.Errorf("without domain rules: name %q, data %q", name, got)
	}

	// A port where the server speaks first is left alone as well.
	name, got = run(t, true, "198.51.100.1:22", request)
	if name != "" || !bytes.Equal(got, request) {
		t.Errorf("server-first port: name %q, data %q", name, got)
	}
}
