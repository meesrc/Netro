//go:build linux || darwin

package tunnel

import "netro/internal/logx"

// guard stands for the Windows rules that stop programs from going around
// the TUN device by binding to the physical adapter (see guard_windows.go).
//
// Linux needs none: the policy routing rules installed for the device apply
// whatever address a socket is bound to, so such traffic is captured too.
// macOS may route a socket bound to an adapter's address out of that
// adapter (scoped routing); whether it does with the routes sing-tun sets
// up has not been tried, see docs/ROADMAP.md.
type guard struct{}

func startGuard(string, []string, *logx.Log) (*guard, error) { return nil, nil }

func (*guard) Close() error { return nil }
