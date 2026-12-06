package process

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// Supported reports whether connections can be traced to programs here.
const Supported = true

// Linux lists every socket with its inode and owner under /proc/net, and
// every process shows the sockets it holds as links named "socket:[inode]"
// in /proc/<pid>/fd. Reading another user's fd directory needs root (or
// CAP_SYS_PTRACE), so without it only this user's programs are found; as
// TUN mode runs privileged anyway, that limits system proxy mode at most.

func find(network string, source netip.AddrPort) (string, error) {
	if network != "tcp" && network != "udp" {
		return "", errors.New("unknown network " + network)
	}
	// A dual-stack socket talking IPv4 is listed in the IPv6 file.
	files := []string{network, network + "6"}
	if source.Addr().Is6() {
		files = []string{network + "6", network}
	}
	var lastErr error
	for _, name := range files {
		data, err := os.ReadFile(filepath.Join("/proc/net", name))
		if err != nil {
			lastErr = err
			continue
		}
		entry, ok := pickSocket(parseProcNet(string(data), binary.NativeEndian), network, source)
		if !ok {
			continue
		}
		return holder(entry)
	}
	if lastErr != nil {
		return "", lastErr
	}
	return "", ErrNotFound
}

// holder returns the executable of a process that has the socket open.
func holder(entry socketEntry) (string, error) {
	procs, err := os.ReadDir("/proc")
	if err != nil {
		return "", err
	}
	want := "socket:[" + strconv.FormatUint(entry.inode, 10) + "]"
	for _, p := range procs {
		if !p.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(p.Name()); err != nil {
			continue
		}
		dir := filepath.Join("/proc", p.Name())
		// Only processes of the socket's owner can hold it; skipping the
		// rest keeps this from reading every fd table on the machine.
		if info, err := os.Stat(dir); err != nil {
			continue
		} else if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid != entry.uid && st.Uid != 0 {
			// (Root-owned directories are looked into all the same: that is
			// also how a user's process shows up when it has made itself
			// undumpable, as browsers and password managers do.)
			continue
		}
		fdDir := filepath.Join(dir, "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue // not ours to read, or gone
		}
		for _, fd := range fds {
			if link, err := os.Readlink(filepath.Join(fdDir, fd.Name())); err == nil && link == want {
				exe, err := os.Readlink(filepath.Join(dir, "exe"))
				if err != nil {
					return "", err
				}
				// The file was replaced while the program runs (an update).
				return strings.TrimSuffix(exe, " (deleted)"), nil
			}
		}
	}
	return "", ErrNotFound
}
