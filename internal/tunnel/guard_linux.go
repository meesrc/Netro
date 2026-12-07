//go:build linux

package tunnel

import "netro/internal/logx"

// guard has nothing to do on Linux. The policy routing rules installed for
// the device are looked up whatever address a socket is bound to, so a
// program bound to the physical adapter's address is captured like any
// other (see guard.go for the systems where that is not so).
type guard struct{}

func startGuard(string, Options) (*guard, error) { return nil, nil }

func (*guard) Close() error { return nil }

// RecoverGuard has nothing to undo on Linux.
func RecoverGuard(string, *logx.Log) {}
