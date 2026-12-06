package engine

import (
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"netro/internal/dns"
	"netro/internal/logx"
	"netro/internal/sysdns"
	"netro/internal/tunnel"
)

// dnsSettleDelay is how long the network must stay quiet before the system
// DNS is read again. A network switch produces a burst of route and link
// events, and DHCP delivers the new servers a moment after the link is up.
const dnsSettleDelay = 2 * time.Second

// systemDNS returns the DNS servers of the physical network. While the TUN
// device is up the OS may list a server for it too (Windows does); that one
// is the tunnel itself and asking it would loop, so it is filtered out.
func systemDNS() ([]string, error) {
	found, err := sysdns.Servers()
	if err != nil {
		return nil, err
	}
	own := tunnel.Addresses()
	var out []string
	for _, a := range found {
		if !slices.ContainsFunc(own, func(p netip.Prefix) bool { return p.Contains(a) }) {
			out = append(out, a.String())
		}
	}
	if len(out) == 0 {
		return nil, sysdns.ErrNone
	}
	return out, nil
}

// dnsWatcher keeps the split-DNS servers in step with the system while a TUN
// session runs: after the machine moves to another network (Wi-Fi switched,
// cable plugged, VPN connected) the servers of the old one are usually
// unreachable.
type dnsWatcher struct {
	log      *logx.Log
	resolver *dns.Resolver
	lookup   func() ([]string, error)
	delay    time.Duration

	mu      sync.Mutex
	timer   *time.Timer
	current []string
	stopped bool
}

func newDNSWatcher(log *logx.Log, resolver *dns.Resolver, current []string, lookup func() ([]string, error)) *dnsWatcher {
	return &dnsWatcher{log: log, resolver: resolver, lookup: lookup, delay: dnsSettleDelay, current: current}
}

// trigger is called on every network event. It only (re)arms a timer, so the
// burst of events of one change leads to a single lookup once things settle.
func (w *dnsWatcher) trigger() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.stopped {
		return
	}
	if w.timer == nil {
		w.timer = time.AfterFunc(w.delay, w.refresh)
	} else {
		w.timer.Reset(w.delay)
	}
}

func (w *dnsWatcher) refresh() {
	servers, err := w.lookup()
	if err != nil {
		// Typically "no network right now". Keep what we have: the next
		// event (the network coming back) triggers another look, and until
		// then failed direct lookups fall back to the remote DNS.
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.stopped || slices.Equal(servers, w.current) {
		return
	}
	w.current = servers
	w.resolver.Direct.SetServers(servers)
	// Answers from the previous network (intranet names, the CDN nodes
	// nearest to it) may be wrong here.
	w.resolver.Flush()
	w.log.Infof("network changed, direct names now resolve via %s", strings.Join(servers, ", "))
}

func (w *dnsWatcher) stop() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.stopped = true
	if w.timer != nil {
		w.timer.Stop()
	}
}
