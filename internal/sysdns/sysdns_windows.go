package sysdns

import (
	"fmt"
	"net/netip"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const ifTypeTunnel = 131 // IF_TYPE_TUNNEL: Teredo, ISATAP and similar

// servers reads the per-adapter DNS settings with GetAdaptersAddresses.
// Adapters that have a default gateway come first: they are the ones that
// actually lead to the internet.
func servers() ([]netip.Addr, error) {
	const flags = windows.GAA_FLAG_INCLUDE_GATEWAYS | windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST
	size := uint32(16 * 1024)
	var buf []byte
	for attempt := 0; ; attempt++ {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			break
		}
		// The call reports the size it needs; the list can also grow
		// between two calls, hence more than one retry.
		if err != windows.ERROR_BUFFER_OVERFLOW || attempt >= 3 {
			return nil, fmt.Errorf("list network adapters: %w", err)
		}
	}

	var routed, other []netip.Addr
	for a := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); a != nil; a = a.Next {
		if a.OperStatus != windows.IfOperStatusUp || a.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK || a.IfType == ifTypeTunnel {
			continue
		}
		for d := a.FirstDnsServerAddress; d != nil; d = d.Next {
			sa, err := d.Address.Sockaddr.Sockaddr()
			if err != nil {
				continue
			}
			var addr netip.Addr
			switch sa := sa.(type) {
			case *syscall.SockaddrInet4:
				addr = netip.AddrFrom4(sa.Addr)
			case *syscall.SockaddrInet6:
				addr = netip.AddrFrom16(sa.Addr)
			default:
				continue
			}
			if a.FirstGatewayAddress != nil {
				routed = append(routed, addr)
			} else {
				other = append(other, addr)
			}
		}
	}
	return append(routed, other...), nil
}
