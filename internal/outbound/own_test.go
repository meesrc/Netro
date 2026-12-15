package outbound

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
)

func TestIsOwnAddr(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1":        true,
		"127.3.2.1":        true,
		"::1":              true,
		"::ffff:127.0.0.1": true,
		"0.0.0.0":          true,
		"::":               true,
		"192.0.2.1":        false, // TEST-NET-1: nobody's interface
		"2001:db8::1":      false,
	} {
		if got := IsOwnAddr(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s: %v", addr, got)
		}
	}
}

// For another machine, Direct refuses to connect to this one, also when
// what it is given is a name: it is the address connected to that counts.
func TestDirectRefusesThisMachineForOthers(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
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
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	d := &Direct{}
	for _, host := range []string{"127.0.0.1", "localhost"} {
		target := net.JoinHostPort(host, port)
		if c, err := d.DialContext(ForOtherMachine(context.Background()), "tcp", target); err == nil {
			c.Close()
			t.Errorf("%s: connected for another machine", target)
		} else if !errors.Is(err, ErrOwnAddress) {
			t.Errorf("%s: %v", target, err)
		}
		c, err := d.DialContext(context.Background(), "tcp", target)
		if err != nil {
			t.Errorf("%s for this machine: %v", target, err)
			continue
		}
		c.Close()
	}
}
