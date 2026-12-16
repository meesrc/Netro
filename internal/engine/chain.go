package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"netro/internal/config"
	"netro/internal/inbound"
	"netro/internal/outbound"
	"netro/internal/xray"
)

// way is the way out of a session: through one server, or through several
// in a row (a node chain), each reached through the ones before it.
type way struct {
	dialer  outbound.Dialer
	hops    []config.Profile
	closers []func() // what was started for it: cores, and the ports that lead them out
	// failed holds, of each core, what is closed when it was given up on
	// (xray.Process.Failed).
	failed []<-chan struct{}
}

func (w *way) close() {
	for i := len(w.closers) - 1; i >= 0; i-- {
		w.closers[i]()
	}
	w.closers = nil
}

// hopsOf returns the servers a profile stands for: itself, or for a node
// chain the servers that were handed over with it.
func hopsOf(p config.Profile, hops []config.Profile) ([]config.Profile, error) {
	if p.Type != config.ProxyChain {
		return []config.Profile{p}, nil
	}
	if len(hops) < 2 {
		return nil, errors.New("a node chain needs at least two servers")
	}
	for _, h := range hops {
		if h.Type == config.ProxyChain {
			return nil, errors.New("a node chain cannot hold another chain")
		}
	}
	return hops, nil
}

// open builds the way through hops. firstAddr, control and resolve are for
// the socket to the first of them (see outbound.Server); the others are not
// reached from this machine. What the cores print goes to logf.
//
// A server of type "xray" gets a core of its own. One that is not first has
// to connect through the servers before it: for that a port on this machine
// leads through them, and the core is told to go out by it.
func (e *Engine) open(hops []config.Profile, firstAddr string, control outbound.Control, resolve func(context.Context, string) ([]netip.Addr, error), logf func(string, ...any)) (_ *way, err error) {
	w := &way{hops: hops}
	// Whatever was started is stopped again when a later server fails.
	defer func() {
		if err != nil {
			w.close()
		}
	}()
	var previous outbound.Dialer
	for i, hop := range hops {
		label := ""
		if len(hops) > 1 {
			label = fmt.Sprintf("node %d (%s): ", i+1, hop.Name)
		}
		if hop.Type != config.ProxyXray {
			srv := outbound.Server{Via: previous}
			if i == 0 {
				srv.Address, srv.Control, srv.Resolve = firstAddr, control, resolve
			}
			if previous, err = outbound.NewServer(hop, srv); err != nil {
				return nil, fmt.Errorf("%s%w", label, err)
			}
			continue
		}
		outline, err := xray.Parse(hop.Xray)
		if err != nil {
			return nil, fmt.Errorf("%s%w", label, err)
		}
		if outline.SkipsVerification() {
			// The core cannot skip verifying a certificate; it is given the
			// one the server shows now instead, asked for the way the core
			// will connect: from this machine, or through the nodes before.
			dial := (&net.Dialer{Control: control}).DialContext
			if previous != nil {
				dial = previous.DialContext
			}
			outline, err = outline.Pinned(func(address, name string) (string, error) {
				pin, err := xray.FetchPin(context.Background(), dial, address, name)
				if err == nil {
					logf("xray: %sthe certificate of %s is not verified, as asked: accepting the one it shows now (SHA-256 %s…)", label, name, pin[:16])
				}
				return pin, err
			})
			if err != nil {
				return nil, fmt.Errorf("%s%w", label, err)
			}
		}
		if previous != nil {
			bridge, err := inbound.Listen("127.0.0.1:0", previous.DialContext, nil)
			if err != nil {
				return nil, fmt.Errorf("%s%w", label, err)
			}
			w.closers = append(w.closers, func() { bridge.Close() })
			if outline, err = outline.Through(bridge.Addr().(*net.TCPAddr).Port); err != nil {
				return nil, fmt.Errorf("%s%w", label, err)
			}
		}
		core, err := xray.Start(e.xrayDir, outline, logf)
		if err != nil {
			return nil, fmt.Errorf("%s%w", label, err)
		}
		w.closers = append(w.closers, core.Stop)
		w.failed = append(w.failed, core.Failed())
		logf("xray: %score running, SOCKS5 on 127.0.0.1:%d", label, core.Port)
		// From here on this server is the core's port on this machine, which
		// is not reached through any network interface.
		previous, _ = outbound.New(config.Profile{Type: config.ProxySOCKS5, Host: "127.0.0.1", Port: core.Port}, "", nil)
	}
	w.dialer = previous
	if len(hops) > 1 {
		w.dialer = outbound.TCPOnly(previous) // UDP has no way from one server to the next
	}
	return w, nil
}

func sameHops(a, b []config.Profile) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].ID != b[i].ID || !config.SameServer(a[i], b[i]) {
			return false
		}
	}
	return true
}
