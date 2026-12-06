package process

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Supported reports whether connections can be traced to programs here.
const Supported = true

// macOS exports its socket tables through sysctl (what "netstat" reads) as
// a sequence of fixed-size records, one per socket, each made of several C
// structs padded to 8 bytes. There is no header file to import without cgo,
// so the offsets below are spelled out; they follow xnu's
// bsd/netinet/in_pcblist.c (get_pcblist_n) and have been stable for years,
// apart from the record growing in macOS 13 (Darwin 22).
const (
	pcbHeaderSize = 24  // xinpgen at the start of the list
	tcpExtraSize  = 208 // xtcpcb_n, present in TCP records only
	socketOffset  = 104 // xsocket_n follows xinpcb_n
	offLocalPort  = 18  // xinpcb_n.inp_lport, network byte order
	offVersion    = 44  // xinpcb_n.inp_vflag
	offLocalAddr6 = 64  // xinpcb_n.inp_dependladdr; IPv4 uses its last 4 bytes
	offLastPID    = 68  // xsocket_n.so_last_pid, relative to socketOffset
	flagIPv4      = 0x1
	flagIPv6      = 0x2

	procInfoCallPIDInfo = 0x2 // proc_info: PROC_INFO_CALL_PIDINFO
	procPIDPathInfo     = 0xb // PROC_PIDPATHINFO
	procPIDPathInfoSize = 1024
)

var recordSize = func() int {
	release, _ := syscall.Sysctl("kern.osrelease")
	major, _, _ := strings.Cut(release, ".")
	if n, _ := strconv.Atoi(major); n >= 22 {
		return 408
	}
	return 384
}()

func find(network string, source netip.AddrPort) (string, error) {
	name, size := "net.inet.tcp.pcblist_n", recordSize+tcpExtraSize
	switch network {
	case "tcp":
	case "udp":
		name, size = "net.inet.udp.pcblist_n", recordSize
	default:
		return "", errors.New("unknown network " + network)
	}
	buf, err := unix.SysctlRaw(name)
	if err != nil {
		return "", err
	}
	want4 := source.Addr().Is4()
	var fallback uint32
	for i := pcbHeaderSize; i+size <= len(buf); i += size {
		pcb, sock := buf[i:], buf[i+socketOffset:]
		if binary.BigEndian.Uint16(pcb[offLocalPort:]) != source.Port() {
			continue
		}
		var local netip.Addr
		switch version := pcb[offVersion]; {
		case version&flagIPv4 != 0 && want4:
			local = netip.AddrFrom4([4]byte(pcb[offLocalAddr6+12 : offLocalAddr6+16]))
		case version&flagIPv6 != 0 && !want4:
			local = netip.AddrFrom16([16]byte(pcb[offLocalAddr6 : offLocalAddr6+16]))
		default:
			continue
		}
		pid := binary.NativeEndian.Uint32(sock[offLastPID:])
		if local == source.Addr() {
			return pathOf(pid)
		}
		// A UDP socket is usually bound to "any address".
		if network == "udp" && local.IsUnspecified() {
			fallback = pid
		}
	}
	if fallback != 0 {
		return pathOf(fallback)
	}
	return "", ErrNotFound
}

// pathOf is proc_pidpath(3), which libproc implements with this system call.
func pathOf(pid uint32) (string, error) {
	buf := make([]byte, procPIDPathInfoSize)
	_, _, errno := syscall.Syscall6(syscall.SYS_PROC_INFO,
		procInfoCallPIDInfo, uintptr(pid), procPIDPathInfo, 0,
		uintptr(unsafe.Pointer(&buf[0])), procPIDPathInfoSize)
	if errno != 0 {
		return "", errno
	}
	return unix.ByteSliceToString(buf), nil
}
