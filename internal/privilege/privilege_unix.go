//go:build !windows

package privilege

import (
	"errors"
	"os"
	"runtime"
)

// Elevated reports whether the process runs as root.
//
// On Linux a non-root process may still hold CAP_NET_ADMIN, so callers should
// treat false as "probably cannot" rather than refusing outright.
func Elevated() bool {
	return os.Geteuid() == 0
}

// Hint explains how to obtain the rights TUN mode needs.
func Hint() string {
	if runtime.GOOS == "linux" {
		return "TUN mode needs root or CAP_NET_ADMIN. Run Netro with sudo, or grant the capability: sudo setcap cap_net_admin,cap_net_bind_service+ep <path to netro>"
	}
	return "TUN mode needs root. Start Netro with sudo."
}

// CanRelaunch reports whether Relaunch is implemented on this OS.
const CanRelaunch = false

// Relaunch is only available on Windows (UAC). macOS and Linux need a
// privileged helper, which is tracked in docs/ROADMAP.md.
func Relaunch() error {
	return errors.New("automatic elevation is not available on this operating system")
}
