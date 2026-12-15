package outbound

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
)

// ErrOwnAddress refuses a connection made for another machine to this one.
var ErrOwnAddress = errors.New("the proxy does not connect other machines to this one")

type forOtherKey struct{}

// ForOtherMachine marks ctx as that of a connection made for another
// machine (a LAN or internet client of the proxy). Direct then refuses to
// connect it to this machine itself: what listens here for this machine
// only (the cores behind the proxy, the web interface, a database), or
// what the firewall keeps from the network, is not for the others. The
// check is made on the address actually connected to, after the name was
// resolved, so a name that points at 127.0.0.1 does not get round it.
func ForOtherMachine(ctx context.Context) context.Context {
	return context.WithValue(ctx, forOtherKey{}, true)
}

func forOtherMachine(ctx context.Context) bool {
	v, _ := ctx.Value(forOtherKey{}).(bool)
	return v
}

// IsOwnAddr reports whether ip is this machine: loopback, unspecified, or
// an address of one of its network interfaces.
func IsOwnAddr(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	if ip.IsLoopback() || ip.IsUnspecified() {
		return true
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		prefix, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		if own, ok := netip.AddrFromSlice(prefix.IP); ok && own.Unmap() == ip {
			return true
		}
	}
	return false
}

// refuseOwn is a Control that refuses sockets connecting to this machine.
func refuseOwn(next Control) Control {
	return func(network, address string, c syscall.RawConn) error {
		if to, err := netip.ParseAddrPort(address); err == nil && IsOwnAddr(to.Addr()) {
			return ErrOwnAddress
		}
		if next != nil {
			return next(network, address, c)
		}
		return nil
	}
}
