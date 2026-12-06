package process

import (
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"strconv"
	"strings"
)

// The parser for Linux's /proc/net/{tcp,tcp6,udp,udp6}. It has no build tag
// so that its tests run on every system.

// socketEntry is one line of such a file.
type socketEntry struct {
	local netip.AddrPort
	uid   uint32
	inode uint64
}

// parseProcNet returns the sockets listed in text. order is the byte order
// of the machine that produced it: the kernel prints addresses as 32-bit
// words in its own byte order.
//
//	sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
//	 0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 ...
func parseProcNet(text string, order binary.ByteOrder) []socketEntry {
	var out []socketEntry
	for line := range strings.Lines(text) {
		f := strings.Fields(line)
		if len(f) < 10 {
			continue
		}
		local, ok := parseProcAddr(f[1], order)
		if !ok {
			continue // the header line
		}
		uid, err1 := strconv.ParseUint(f[7], 10, 32)
		inode, err2 := strconv.ParseUint(f[9], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		out = append(out, socketEntry{local: local, uid: uint32(uid), inode: inode})
	}
	return out
}

func parseProcAddr(s string, order binary.ByteOrder) (netip.AddrPort, bool) {
	addrHex, portHex, ok := strings.Cut(s, ":")
	if !ok || (len(addrHex) != 8 && len(addrHex) != 32) {
		return netip.AddrPort{}, false
	}
	raw, err := hex.DecodeString(addrHex)
	if err != nil {
		return netip.AddrPort{}, false
	}
	port, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return netip.AddrPort{}, false
	}
	// Each group of eight digits is a word printed most significant digit
	// first; put its bytes back the way they lie in memory.
	for i := 0; i+4 <= len(raw); i += 4 {
		order.PutUint32(raw[i:], binary.BigEndian.Uint32(raw[i:]))
	}
	addr, _ := netip.AddrFromSlice(raw)
	return netip.AddrPortFrom(addr.Unmap(), uint16(port)), true
}

// pickSocket chooses the entry bound to source. A UDP socket is usually
// bound to "any address", so for UDP the port alone can decide.
func pickSocket(entries []socketEntry, network string, source netip.AddrPort) (socketEntry, bool) {
	var fallback socketEntry
	found := false
	for _, e := range entries {
		if e.inode == 0 || e.local.Port() != source.Port() {
			continue
		}
		if e.local.Addr() == source.Addr() {
			return e, true
		}
		if network == "udp" && e.local.Addr().IsUnspecified() && !found {
			fallback, found = e, true
		}
	}
	return fallback, found
}
