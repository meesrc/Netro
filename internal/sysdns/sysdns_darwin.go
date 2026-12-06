package sysdns

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"time"
)

// servers asks configd (through scutil) for the resolver configuration,
// which covers every network service, and adds /etc/resolv.conf, which macOS
// keeps in step with the primary service, in case scutil is unavailable.
func servers() ([]netip.Addr, error) {
	var out []netip.Addr

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	scutil, scutilErr := exec.CommandContext(ctx, "/usr/sbin/scutil", "--dns").Output()
	if scutilErr == nil {
		out = append(out, parseScutil(string(scutil))...)
	}

	data, fileErr := os.ReadFile("/etc/resolv.conf")
	if fileErr == nil {
		out = append(out, parseResolvConf(string(data))...)
	}

	if scutilErr != nil && fileErr != nil {
		return nil, scutilErr
	}
	return out, nil
}
