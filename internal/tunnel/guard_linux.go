//go:build linux

package tunnel

import (
	"errors"
	"os"

	"github.com/sagernet/netlink"
	tun "github.com/sagernet/sing-tun"

	"netro/internal/logx"
)

// guard has no rules of its own on Linux. The policy routing rules installed
// for the device are looked up whatever address a socket is bound to, so a
// program bound to the physical adapter's address is captured like any
// other (see guard.go for the systems where that is not so).
//
// What it does is note, in Options.GuardState, that the device's rules are
// in place. They are removed with the device, but not when the app dies:
// then the routes go with the device, and most rules are harmless without
// them, but strict routing also adds one that makes IPv6 unreachable when
// the device has no IPv6 address, and that one would stay until the next
// TUN session or a reboot. RecoverGuard removes them.
type guard struct{ state string }

func startGuard(_ string, opts Options) (*guard, error) {
	if opts.GuardState != "" {
		_ = os.WriteFile(opts.GuardState, []byte("linux policy routing rules\n"), 0o600)
	}
	return &guard{state: opts.GuardState}, nil
}

func (g *guard) Close() error {
	if g != nil && g.state != "" {
		_ = os.Remove(g.state)
	}
	return nil
}

// RecoverGuard removes the policy routing rules of a TUN session that ended
// without taking them away, as the device itself does when it is closed:
// every rule in the range of priorities it uses.
func RecoverGuard(state string, log *logx.Log) {
	if state == "" {
		return
	}
	if _, err := os.Stat(state); err != nil {
		return
	}
	if err := removeRules(); err != nil {
		log.Warnf("could not remove the routing rules left over from a previous run: %v", err)
		return
	}
	_ = os.Remove(state)
	log.Warnf("removed routing rules left over from a previous run")
}

func removeRules() error {
	rules, err := netlink.RuleList(netlink.FAMILY_ALL)
	if err != nil {
		return err
	}
	first := tun.DefaultIPRoute2RuleIndex
	var errs []error
	for _, rule := range rules {
		if rule.Priority < first || rule.Priority > first+10 {
			continue
		}
		del := netlink.NewRule()
		del.Family, del.Priority = rule.Family, rule.Priority
		if err := netlink.RuleDel(del); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
