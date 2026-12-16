package outbound

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"

	"netro/internal/config"
)

// A server found by name is looked up again when the addresses kept for it
// stop answering: it has moved (a dynamic address), and is followed there
// without reconnecting.
func TestServerFollowsNewAddress(t *testing.T) {
	old, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := old.Addr().(*net.TCPAddr).Port
	moved, err := net.Listen("tcp6", net.JoinHostPort("::1", strconv.Itoa(port)))
	if err != nil {
		old.Close()
		t.Skipf("no IPv6 loopback on port %d: %v", port, err)
	}
	defer moved.Close()
	for _, ln := range []net.Listener{old, moved} {
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				c.Close()
			}
		}()
	}

	var lookups atomic.Int32
	where := netip.MustParseAddr("127.0.0.1")
	d, err := NewServer(config.Profile{Type: config.ProxySOCKS5, Host: "proxy.example", Port: port}, Server{
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			lookups.Add(1)
			return []netip.Addr{where}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := &d.(*SOCKS5).Server
	dial := func() error {
		conn, err := s.dial(context.Background(), "tcp", s.Address)
		if err == nil {
			conn.Close()
		}
		return err
	}
	for range 2 {
		if err := dial(); err != nil {
			t.Fatal(err)
		}
	}
	if n := lookups.Load(); n != 1 {
		t.Fatalf("%d lookups for two connections, want 1 (the address is kept)", n)
	}
	old.Close()
	where = netip.MustParseAddr("::1")
	if err := dial(); err != nil {
		t.Fatalf("after the server moved: %v", err)
	}
	if n := lookups.Load(); n != 2 {
		t.Fatalf("%d lookups, want 2", n)
	}
}
