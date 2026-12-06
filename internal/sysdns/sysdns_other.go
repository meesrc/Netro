//go:build !(windows || linux || darwin)

package sysdns

import (
	"errors"
	"net/netip"
)

func servers() ([]netip.Addr, error) {
	return nil, errors.New("reading the system DNS servers is not supported on this operating system")
}
