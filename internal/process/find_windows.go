package process

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Supported reports whether connections can be traced to programs here.
const Supported = true

// Windows keeps a table of every TCP connection and UDP socket with the ID
// of the process that owns it (what "netstat -o" prints).
var (
	iphlpapi            = windows.NewLazySystemDLL("iphlpapi.dll")
	getExtendedTCPTable = iphlpapi.NewProc("GetExtendedTcpTable")
	getExtendedUDPTable = iphlpapi.NewProc("GetExtendedUdpTable")
)

const (
	tcpTableOwnerPIDAll = 5 // TCP_TABLE_OWNER_PID_ALL
	udpTableOwnerPID    = 1 // UDP_TABLE_OWNER_PID
)

// Row layouts (all fields are 32-bit; ports are in network byte order in the
// first two bytes of their field):
//
//	MIB_TCPROW_OWNER_PID   state, localAddr, localPort, remoteAddr, remotePort, pid
//	MIB_TCP6ROW_OWNER_PID  localAddr[16], localScope, localPort, remoteAddr[16], remoteScope, remotePort, state, pid
//	MIB_UDPROW_OWNER_PID   localAddr, localPort, pid
//	MIB_UDP6ROW_OWNER_PID  localAddr[16], localScope, localPort, pid
type layout struct {
	size, addr, addrLen, port, pid int
}

var layouts = map[string]map[bool]layout{
	"tcp": {false: {size: 24, addr: 4, addrLen: 4, port: 8, pid: 20}, true: {size: 56, addr: 0, addrLen: 16, port: 20, pid: 52}},
	"udp": {false: {size: 12, addr: 0, addrLen: 4, port: 4, pid: 8}, true: {size: 28, addr: 0, addrLen: 16, port: 20, pid: 24}},
}

func table(network string, v6 bool) ([]byte, error) {
	proc, class := getExtendedTCPTable, uintptr(tcpTableOwnerPIDAll)
	if network == "udp" {
		proc, class = getExtendedUDPTable, udpTableOwnerPID
	}
	family := uintptr(windows.AF_INET)
	if v6 {
		family = windows.AF_INET6
	}
	if err := proc.Find(); err != nil {
		return nil, err
	}
	size := uint32(16 << 10)
	for range 6 {
		buf := make([]byte, size)
		ret, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, family, class, 0)
		switch windows.Errno(ret) {
		case windows.ERROR_SUCCESS:
			return buf, nil
		case windows.ERROR_INSUFFICIENT_BUFFER:
			size += 8 << 10 // the table grew meanwhile; size now holds what is needed
		default:
			return nil, windows.Errno(ret)
		}
	}
	return nil, errors.New("the connection table keeps growing")
}

// owner returns the process ID of the socket bound to source, or 0.
func owner(network string, source netip.AddrPort, v6 bool) (uint32, error) {
	l, ok := layouts[network][v6]
	if !ok {
		return 0, errors.New("unknown network " + network)
	}
	buf, err := table(network, v6)
	if err != nil {
		return 0, err
	}
	if len(buf) < 4 {
		return 0, nil
	}
	count := int(binary.LittleEndian.Uint32(buf))
	var fallback uint32
	for i := 0; i < count; i++ {
		start := 4 + i*l.size
		if start+l.size > len(buf) {
			break
		}
		row := buf[start : start+l.size]
		if binary.BigEndian.Uint16(row[l.port:]) != source.Port() {
			continue
		}
		addr, _ := netip.AddrFromSlice(row[l.addr : l.addr+l.addrLen])
		addr = addr.Unmap()
		pid := binary.LittleEndian.Uint32(row[l.pid:])
		if addr == source.Addr() {
			return pid, nil
		}
		// A UDP socket is usually bound to "any address".
		if network == "udp" && addr.IsUnspecified() {
			fallback = pid
		}
	}
	return fallback, nil
}

func find(network string, source netip.AddrPort) (string, error) {
	// A dual-stack socket talking IPv4 is listed in the IPv6 table.
	pid, err := owner(network, source, source.Addr().Is6())
	if err == nil && pid == 0 {
		pid, err = owner(network, source, !source.Addr().Is6())
	}
	if err != nil {
		return "", err
	}
	switch pid {
	case 0:
		return "", ErrNotFound
	case 4:
		return "System", nil // the kernel; it has no image file
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf[:size]), nil
}
