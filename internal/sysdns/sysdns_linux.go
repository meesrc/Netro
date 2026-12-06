package sysdns

import (
	"net/netip"
	"os"
)

// resolv.conf locations, most informative first.
//
// With systemd-resolved, /etc/resolv.conf only names the local stub
// (127.0.0.53); the servers it forwards to are listed in the file under
// /run/systemd/resolve. NetworkManager without resolved keeps its own copy
// when /etc/resolv.conf points at a local dnsmasq.
var resolvConfPaths = []string{
	"/run/systemd/resolve/resolv.conf",
	"/etc/resolv.conf",
	"/run/NetworkManager/no-stub-resolv.conf",
	"/run/NetworkManager/resolv.conf",
}

func servers() ([]netip.Addr, error) {
	var out []netip.Addr
	var firstErr error
	read := false
	for _, path := range resolvConfPaths {
		data, err := os.ReadFile(path)
		if err != nil {
			if firstErr == nil && !os.IsNotExist(err) {
				firstErr = err
			}
			continue
		}
		read = true
		out = append(out, parseResolvConf(string(data))...)
	}
	if !read && firstErr != nil {
		return nil, firstErr
	}
	return out, nil
}
