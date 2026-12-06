//go:build !windows && !linux && !darwin

package process

import (
	"errors"
	"net/netip"
)

// Supported reports whether connections can be traced to programs here.
const Supported = false

func find(string, netip.AddrPort) (string, error) {
	return "", errors.New("process rules are not supported on this system")
}
