//go:build windows || linux || darwin

package tunnel

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"

	"netro/internal/dns"
	"netro/internal/logx"
)

// directDialer is a recordingDialer whose rules send every TCP connection
// directly, as for a proxy program on this machine that a process rule lets
// out.
type directDialer struct{ recordingDialer }

func (d *directDialer) TCPDirect(_, _ netip.AddrPort) bool { return true }

// A connection to port 53 that the rules send directly is passed on, not
// answered: a local proxy program carries our own queries to the remote DNS
// that way, and answering them would send each one round again for ever.
func TestDirectDNSOverTCPIsPassedOn(t *testing.T) {
	d := &directDialer{recordingDialer{sniffed: make(chan string, 1), upstream: make(chan net.Conn, 1)}}
	asked := make(chan struct{}, 1)
	resolver := dns.New(func(context.Context, string, string) (net.Conn, error) {
		asked <- struct{}{}
		return nil, io.EOF
	}, "203.0.113.53:53")
	h := &handler{ctx: context.Background(), dialer: d, resolver: resolver, log: logx.New(10)}

	app, captured := net.Pipe()
	defer app.Close()
	go h.NewConnectionEx(context.Background(), captured, M.ParseSocksaddr("172.19.0.1:50000"), M.ParseSocksaddr("223.5.5.5:53"), nil)
	select {
	case up := <-d.upstream:
		up.Close()
	case <-asked:
		t.Fatal("a direct connection to port 53 was answered by the resolver")
	case <-time.After(5 * time.Second):
		t.Fatal("the connection was not passed on")
	}
}

// One to the device's own address is answered even when the rules would
// send it directly: there is nothing there to pass it on to.
func TestDNSOverTCPToTheDeviceIsAnswered(t *testing.T) {
	d := &directDialer{recordingDialer{sniffed: make(chan string, 1), upstream: make(chan net.Conn, 1)}}
	asked := make(chan struct{}, 1)
	resolver := dns.New(func(context.Context, string, string) (net.Conn, error) {
		asked <- struct{}{}
		return nil, io.EOF
	}, "203.0.113.53:53")
	h := &handler{ctx: context.Background(), dialer: d, resolver: resolver, log: logx.New(10)}

	app, captured := net.Pipe()
	defer app.Close()
	go h.NewConnectionEx(context.Background(), captured, M.ParseSocksaddr("172.19.0.1:50000"), M.ParseSocksaddr("172.19.0.2:53"), nil)
	query := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
	framed := binary.BigEndian.AppendUint16(nil, uint16(len(query)))
	go func() { _, _ = app.Write(append(framed, query...)) }()
	select {
	case <-asked:
	case <-d.upstream:
		t.Fatal("a connection to the device's own address was passed on")
	case <-time.After(5 * time.Second):
		t.Fatal("the query was not answered")
	}
}
