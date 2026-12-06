// Package route decides, per connection, whether traffic goes through the
// upstream proxy, straight out, or nowhere. It is used the same way by the
// local mixed port (system proxy mode) and by the TUN device.
package route

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"go4.org/netipx"

	"netro/internal/config"
	"netro/internal/geo"
	"netro/internal/outbound"
	"netro/internal/process"
)

// ErrBlocked is returned for destinations a rule refuses.
var ErrBlocked = errors.New("blocked by rule")

const resolveTimeout = 3 * time.Second

// Router is a compiled rule set. It is immutable and safe for concurrent use.
type Router struct {
	rules       []rule
	def         config.Action
	needsIP     bool
	needsDomain bool
	// needsProcess: some rule asks which program a connection belongs to.
	needsProcess bool
}

type rule struct {
	action config.Action
	// Exactly one of these is set.
	domain func(string) bool
	ip     func(netip.Addr) bool
	proc   func(process.Info) bool
}

// New compiles a rule set.
func New(rs config.RuleSet) (*Router, error) {
	if err := rs.Validate(); err != nil {
		return nil, err
	}
	r := &Router{def: rs.Default}

	// Subscriptions bring tens of thousands of rules. Testing them one by
	// one for every connection would be slow, so runs of consecutive name
	// rules (or address rules) with the same action are merged into one
	// lookup table. Order between runs is untouched, so "first match wins"
	// still holds.
	var names *nameGroup
	var addrs *addrGroup
	var procs *procGroup
	flush := func() {
		if procs != nil {
			r.rules = append(r.rules, rule{action: procs.action, proc: procs.match})
			r.needsProcess = true
			procs = nil
		}
		if names != nil {
			r.rules = append(r.rules, rule{action: names.action, domain: names.match})
			r.needsDomain = true
			names = nil
		}
		if addrs != nil {
			set, _ := addrs.builder.IPSet()
			r.rules = append(r.rules, rule{action: addrs.action, ip: set.Contains})
			r.needsIP = true
			addrs = nil
		}
	}

	for i, src := range rs.Rules {
		c := rule{action: src.Action}
		value := src.Value
		switch src.Type {
		case config.RuleDomain, config.RuleDomainSuffix:
			if names == nil || names.action != src.Action {
				flush()
				names = &nameGroup{action: src.Action, full: map[string]struct{}{}, suffix: map[string]struct{}{}}
			}
			if src.Type == config.RuleDomain {
				names.full[value] = struct{}{}
			} else {
				names.suffix[value] = struct{}{}
			}
			continue
		case config.RuleIPCIDR:
			prefix, err := netip.ParsePrefix(value)
			if err != nil {
				return nil, fmt.Errorf("rule %d: %w", i+1, err)
			}
			if addrs == nil || addrs.action != src.Action {
				flush()
				addrs = &addrGroup{action: src.Action}
			}
			addrs.builder.AddPrefix(prefix)
			continue
		case config.RuleProcess, config.RuleProcessPath:
			if procs == nil || procs.action != src.Action {
				flush()
				procs = &procGroup{action: src.Action, names: map[string]struct{}{}, paths: map[string]struct{}{}}
			}
			if src.Type == config.RuleProcess {
				procs.names[process.NormalizeName(value)] = struct{}{}
			} else {
				procs.paths[process.NormalizePath(value)] = struct{}{}
			}
			continue
		case config.RuleDomainKeyword:
			c.domain = func(d string) bool { return strings.Contains(d, value) }
		case config.RuleGeoSite:
			match, ok := geo.SiteMatcher(value)
			if !ok {
				return nil, fmt.Errorf("rule %d: unknown geosite set %q", i+1, value)
			}
			c.domain = match
		case config.RuleGeoIP:
			match, ok := geo.Matcher(value)
			if !ok {
				return nil, fmt.Errorf("rule %d: unknown geoip set %q", i+1, value)
			}
			c.ip = match
		}
		flush()
		if c.domain != nil {
			r.needsDomain = true
		} else {
			r.needsIP = true
		}
		r.rules = append(r.rules, c)
	}
	flush()
	return r, nil
}

// nameGroup is a run of domain / domain-suffix rules sharing one action.
type nameGroup struct {
	action config.Action
	full   map[string]struct{}
	suffix map[string]struct{}
}

func (g *nameGroup) match(domain string) bool {
	if _, ok := g.full[domain]; ok {
		return true
	}
	for {
		if _, ok := g.suffix[domain]; ok {
			return true
		}
		i := strings.IndexByte(domain, '.')
		if i < 0 {
			return false
		}
		domain = domain[i+1:]
	}
}

// procGroup is a run of process / process-path rules sharing one action.
type procGroup struct {
	action config.Action
	names  map[string]struct{}
	paths  map[string]struct{}
}

func (g *procGroup) match(p process.Info) bool {
	if _, ok := g.names[process.NormalizeName(p.Name)]; ok && p.Name != "" {
		return true
	}
	_, ok := g.paths[process.NormalizePath(p.Path)]
	return ok && p.Path != ""
}

// addrGroup is a run of ip-cidr rules sharing one action.
type addrGroup struct {
	action  config.Action
	builder netipx.IPSetBuilder
}

// Match returns the action of the first matching rule. domain may be empty
// when only the address is known. ip is called at most once, and only when
// an address rule has to be evaluated, so that looking the address up can be
// skipped whenever a domain rule settles the matter first; it returns the
// zero Addr when the address is unknown.
func (r *Router) Match(domain string, ip func() netip.Addr) config.Action {
	return r.MatchFrom(domain, ip, nil)
}

// MatchFrom is Match for a connection whose origin is known. proc returns
// the program that opened it (the zero Info when that cannot be told); like
// ip it is called at most once and only when a process rule is reached. A
// nil proc means the origin is unknown, and process rules do not match.
func (r *Router) MatchFrom(domain string, ip func() netip.Addr, proc func() process.Info) config.Action {
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")
	var addr netip.Addr
	resolved := false
	var program process.Info
	asked := false
	for _, c := range r.rules {
		if c.proc != nil {
			if proc == nil {
				continue
			}
			if !asked {
				program, asked = proc(), true
			}
			if c.proc(program) {
				return c.action
			}
			continue
		}
		if c.domain != nil {
			if domain != "" && c.domain(domain) {
				return c.action
			}
			continue
		}
		if !resolved {
			addr, resolved = ip().Unmap(), true
		}
		if addr.IsValid() && c.ip(addr) {
			return c.action
		}
	}
	return r.def
}

// DirectByName reports whether the rules send domain straight out on the
// strength of its name alone, that is, whether the first domain rule that
// matches says "direct". Address rules are skipped: this is asked while the
// name is being resolved, when there is no address yet.
func (r *Router) DirectByName(domain string) bool {
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")
	if domain == "" {
		return false
	}
	for _, c := range r.rules {
		if c.domain != nil && c.domain(domain) {
			return c.action == config.ActionDirect
		}
	}
	return false
}

// Dialer opens connections according to a Router, which can be replaced
// while connections are being made (rules edited, subscription updated).
type Dialer struct {
	router atomic.Pointer[Router]
	Proxy  outbound.Dialer
	Direct *outbound.Direct
	// Reverse optionally maps an address back to the host name it was
	// resolved from. TUN mode only sees addresses; this is what lets domain
	// rules work there.
	Reverse func(netip.Addr) string
	// Process optionally tells which program a connection comes from, given
	// where it comes from. Without it process rules never match.
	Process func(network string, source netip.AddrPort) process.Info
}

// NewDialer returns a Dialer that starts out with router.
func NewDialer(router *Router, proxy outbound.Dialer, direct *outbound.Direct) *Dialer {
	d := &Dialer{Proxy: proxy, Direct: direct}
	d.router.Store(router)
	return d
}

// SetRouter switches to another rule set. Connections that are already open
// are not affected.
func (d *Dialer) SetRouter(router *Router) { d.router.Store(router) }

// DirectByName is Router.DirectByName of the current router.
func (d *Dialer) DirectByName(domain string) bool { return d.router.Load().DirectByName(domain) }

// decide returns the action for host (a name or an IP literal) and, when it
// is known, the address of the destination.
func (d *Dialer) decide(ctx context.Context, host string) (config.Action, netip.Addr) {
	return d.decideNamed(ctx, host, "")
}

// decideNamed is decide with a host name learned from the connection itself
// (see package sniff). For an IP destination it takes precedence over the
// DNS reverse mapping: it is what the client actually asked for, and it is
// there even when the address was never resolved through us.
func (d *Dialer) decideNamed(ctx context.Context, host, sniffed string) (config.Action, netip.Addr) {
	router := d.router.Load()
	// Whoever accepted the connection noted where it came from.
	var program func() process.Info
	if router.needsProcess && d.Process != nil {
		if source, ok := process.SourceFrom(ctx); ok {
			program = func() process.Info { return d.Process(source.Network, source.Addr) }
		}
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		domain := sniffed
		if domain == "" && d.Reverse != nil && router.needsDomain {
			domain = d.Reverse(addr)
		}
		return router.MatchFrom(domain, func() netip.Addr { return addr }, program), addr
	}
	var resolved netip.Addr
	action := router.MatchFrom(host, func() netip.Addr {
		resolved = lookup(ctx, host)
		return resolved
	}, program)
	return action, resolved
}

// lookup resolves host with the system resolver, preferring IPv4. Failure is
// not an error here: address rules simply do not match and the proxy gets to
// resolve the name.
func lookup(ctx context.Context, host string) netip.Addr {
	ctx, cancel := context.WithTimeout(ctx, resolveTimeout)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addrs) == 0 {
		return netip.Addr{}
	}
	for _, a := range addrs {
		if a.Unmap().Is4() {
			return a.Unmap()
		}
	}
	return addrs[0]
}

// NeedsDomain reports whether the rules in force contain domain rules, that
// is, whether finding out the host name of a connection can change anything.
func (d *Dialer) NeedsDomain() bool { return d.router.Load().needsDomain }

// DialContext opens a TCP stream to address ("host:port").
func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return d.DialNamed(ctx, network, address, "")
}

// DialNamed is DialContext for a destination given as an IP address whose
// host name is known from the connection (sniffed is "" when it is not).
// The name only decides the route; the connection still goes to address.
func (d *Dialer) DialNamed(ctx context.Context, network, address, sniffed string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	action, addr := d.decideNamed(ctx, host, sniffed)
	switch action {
	case config.ActionBlock:
		return nil, ErrBlocked
	case config.ActionDirect:
		if addr.IsValid() {
			address = net.JoinHostPort(addr.String(), port)
		}
		return d.Direct.DialContext(ctx, network, address)
	default:
		// The original address is passed on, so names are resolved by the
		// proxy rather than with the local answer used for matching.
		return d.Proxy.DialContext(ctx, network, address)
	}
}

// UDPAllowed reports whether a UDP flow to destination can be carried.
// source is where the flow comes from, sniffed the host name found in its
// first packet, or "".
func (d *Dialer) UDPAllowed(source, destination netip.AddrPort, sniffed string) bool {
	ctx := process.WithSource(context.Background(), "udp", source)
	switch action, _ := d.decideNamed(ctx, destination.Addr().String(), sniffed); action {
	case config.ActionBlock:
		return false
	case config.ActionDirect:
		return true
	default:
		return d.Proxy.SupportsUDP()
	}
}

// ListenPacketTo opens the UDP transport for a flow whose first packet goes
// to destination. Later packets of the same flow use the same transport.
// sniffed is the host name found in the flow's opening packets, or "".
func (d *Dialer) ListenPacketTo(ctx context.Context, destination netip.AddrPort, sniffed string) (outbound.PacketConn, error) {
	switch action, _ := d.decideNamed(ctx, destination.Addr().String(), sniffed); action {
	case config.ActionBlock:
		return nil, ErrBlocked
	case config.ActionDirect:
		return d.Direct.ListenPacket(ctx, destination.Addr().Unmap().Is6())
	default:
		return d.Proxy.ListenPacket(ctx)
	}
}
