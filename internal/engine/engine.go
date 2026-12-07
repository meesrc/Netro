// Package engine wires the pieces of a proxy session together: the upstream
// dialer, the local mixed listener, the system proxy and the TUN device.
//
// It is platform independent. Anything OS-specific is reached through the
// sysproxy, tunnel and privilege packages, which select their implementation
// with build constraints.
package engine

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"netro/internal/config"
	"netro/internal/dns"
	"netro/internal/inbound"
	"netro/internal/logx"
	"netro/internal/outbound"
	"netro/internal/privilege"
	"netro/internal/process"
	"netro/internal/route"
	"netro/internal/sysproxy"
	"netro/internal/tunnel"
	"netro/internal/xray"
)

// Options describes one session.
type Options struct {
	Profile config.Profile
	// Hops are, for a profile of type "chain", its servers in order.
	Hops     []config.Profile
	Settings config.Settings
	// Rules routes each connection; the zero value proxies everything.
	Rules config.RuleSet
}

// Stats is a snapshot of the traffic counters.
type Stats struct {
	Upload      uint64 // bytes sent since the session started, proxied and direct
	Download    uint64 // bytes received
	Connections int64  // currently open TCP streams
}

// Info describes the running session.
type Info struct {
	Profile    config.Profile
	Mode       config.Mode
	ListenAddr string
	TunName    string
	StartedAt  time.Time
}

// Engine runs at most one session at a time.
type Engine struct {
	log *logx.Log
	// marker is a file that exists while the system proxy points at us. It
	// survives a crash, which lets the next start undo the setting without
	// touching a proxy configured by another program.
	marker string
	// xrayDir is where the Xray core lives (data/xray).
	xrayDir string
	// guardState notes leak-guard rules that would outlive a crash (macOS's
	// pf rules); see tunnel.RecoverGuard.
	guardState string

	mu      sync.Mutex
	session *session

	upload      atomic.Uint64
	download    atomic.Uint64
	connections atomic.Int64
}

type session struct {
	info     Info
	dialer   *countingDialer
	server   *inbound.Server
	wan      *inbound.Server // the port for the internet, when there is one
	monitor  *tunnel.Monitor
	tun      *tunnel.Service
	dnsWatch *dnsWatcher
	sysProxy bool
	// way is how the session gets out: through its server, or its servers
	// in a row. extra are the rules put before the user's so that the Xray
	// cores themselves get out.
	way   *way
	extra []config.Rule
	// previousProxy is what the system proxy was before this session set it
	// (see sysproxy.Snapshot).
	previousProxy string
}

// proxyMarker is the content of the marker file.
type proxyMarker struct {
	Port     int    `json:"port"`
	Previous string `json:"previous,omitempty"`
}

// New returns an idle engine. stateDir is where the crash-recovery marker is
// kept; it may be empty to disable recovery.
func New(log *logx.Log, stateDir string) *Engine {
	e := &Engine{log: log}
	if stateDir != "" {
		e.marker = filepath.Join(stateDir, "sysproxy.active")
		e.xrayDir = filepath.Join(stateDir, "xray")
		e.guardState = filepath.Join(stateDir, "tunguard.active")
	}
	return e
}

// RecoverTunGuard removes the leak-guard rules of a previous run that
// crashed in TUN mode. On macOS they would otherwise keep every program off
// the internet, the TUN device being gone.
func (e *Engine) RecoverTunGuard() {
	tunnel.RecoverGuard(e.guardState, e.log)
}

// RecoverSystemProxy turns the system proxy off if a previous run crashed
// while it was set. Without this the machine looks offline, because the OS
// keeps sending traffic to a port nobody listens on.
func (e *Engine) RecoverSystemProxy() {
	if e.marker == "" {
		return
	}
	data, err := os.ReadFile(e.marker)
	if err != nil {
		return
	}
	var m proxyMarker
	if json.Unmarshal(data, &m) != nil {
		// Written by a version that kept only the port.
		m.Port, _ = strconv.Atoi(strings.TrimSpace(string(data)))
	}
	// A marker whose port is being served is not left over from a crash: it
	// belongs to another copy of the app that is connected right now.
	if m.Port > 0 {
		if conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(m.Port)), 500*time.Millisecond); err == nil {
			conn.Close()
			return
		}
	}
	// Only act if the setting is still ours: the user may have configured
	// something else since.
	if m.Port > 0 && sysproxy.OwnedBy("127.0.0.1", m.Port) {
		if err := sysproxy.Restore(m.Previous); err != nil {
			e.log.Warnf("could not clear the stale system proxy: %v", err)
			return
		}
		e.log.Warnf("cleared a system proxy setting left over from a previous run")
	}
	_ = os.Remove(e.marker)
}

// Running returns the current session, if any.
func (e *Engine) Running() (Info, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.session == nil {
		return Info{}, false
	}
	return e.session.info, true
}

// Stats returns the traffic counters of the current session.
func (e *Engine) Stats() Stats {
	return Stats{
		Upload:      e.upload.Load(),
		Download:    e.download.Load(),
		Connections: e.connections.Load(),
	}
}

// Start begins a session. It fails if one is already running.
func (e *Engine) Start(opts Options) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.session != nil {
		return errors.New("already connected")
	}
	p, s := opts.Profile, opts.Settings
	if err := p.Validate(); err != nil {
		return err
	}
	if s.Mode == config.ModeTun {
		if !tunnel.Supported {
			return errors.New("TUN mode is not supported on this operating system")
		}
		// Windows cannot create the adapter without elevation, so fail early
		// with a clear message. Unix may hold CAP_NET_ADMIN; let it try.
		if privilege.CanRelaunch && !privilege.Elevated() {
			return errors.New(privilege.Hint())
		}
	}

	rules := opts.Rules
	if rules.Name == "" {
		rules = config.RuleSet{Name: "Global", Default: config.ActionProxy}
	}
	hops, err := hopsOf(p, opts.Hops)
	if err != nil {
		return err
	}
	var extra []config.Rule
	for _, hop := range hops {
		if hop.Type != config.ProxyXray {
			continue
		}
		outline, err := xray.Parse(hop.Xray)
		if err != nil {
			return err
		}
		if s.Mode == config.ModeTun {
			extra = append(extra, e.xrayRules(outline)...)
		}
	}
	router, err := route.New(withRules(extra, rules))
	if err != nil {
		return fmt.Errorf("rule set %q: %w", rules.Name, err)
	}

	sess := &session{info: Info{Profile: p, Mode: s.Mode, StartedAt: time.Now()}, extra: extra}
	// Undo whatever was set up if a later step fails.
	ok := false
	defer func() {
		if !ok {
			e.teardown(sess)
		}
	}()

	var control outbound.Control
	var directDNS []string
	autoDNS := false
	serverAddr := ""
	if s.Mode == config.ModeTun {
		// Like the proxy address below, this has to be read while the
		// system still describes the physical network.
		directDNS, autoDNS = e.directDNSServers(s.Tun.DirectDNS)
		// Resolve the proxy host before the tunnel captures DNS: resolving
		// it later would need the proxy, which needs the address.
		// (An Xray core finds its server itself; see xrayRules. Of a chain
		// only the first server is reached from this machine.)
		if first := hops[0]; first.Type != config.ProxyXray {
			ip, err := resolveHost(first.Host)
			if err != nil {
				return fmt.Errorf("resolve proxy server %q: %w", first.Host, err)
			}
			serverAddr = net.JoinHostPort(ip.String(), strconv.Itoa(first.Port))
		}
		var err error
		sess.monitor, err = tunnel.NewMonitor(e.log)
		if err != nil {
			return err
		}
		control = sess.monitor.Control()
	}

	sess.way, err = e.open(hops, serverAddr, control, e.log.Infof)
	if err != nil {
		return err
	}
	proxy := sess.way.dialer
	routed := route.NewDialer(router, proxy, &outbound.Direct{Control: control})
	if process.Supported {
		routed.Process = process.NewFinder().Lookup
	}
	sess.dialer = &countingDialer{Dialer: routed, engine: e}
	var resolver *dns.Resolver
	if s.Mode == config.ModeTun {
		resolver = dns.New(sess.dialer.DialContext, s.Tun.DNS)
		resolver.BlockAAAA = !s.Tun.IPv6
		routed.Reverse = resolver.NameFor
		// Split DNS: what connects directly by name is also resolved
		// directly, through a socket bound to the physical interface.
		resolver.Direct = &dns.Direct{
			Dial:  routed.Direct.DialContext,
			Match: routed.DirectByName,
		}
		resolver.Direct.SetServers(directDNS)
		if autoDNS {
			// Follow the system DNS when the machine moves to another network.
			sess.dnsWatch = newDNSWatcher(e.log, resolver, directDNS, systemDNS)
			sess.monitor.OnNetworkChange(sess.dnsWatch.trigger)
		}
	}

	// Not the connection count: connections of the previous session may
	// still be closing, and each takes itself off the count when it has.
	e.upload.Store(0)
	e.download.Store(0)

	host := "127.0.0.1"
	var guard *inbound.Guard
	if s.AllowLAN {
		// Reachable from other machines, of which those of the local
		// network may use it, without a password.
		host = "0.0.0.0"
		guard = &inbound.Guard{LAN: true}
	}
	listen := net.JoinHostPort(host, strconv.Itoa(s.MixedPort))
	sess.server, err = inbound.ListenGuarded(listen, sess.dialer.DialContext, e.log.Warnf, guard)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", listen, err)
	}
	sess.info.ListenAddr = listen
	e.log.Infof("mixed proxy (SOCKS5 + HTTP) listening on %s", listen)
	if s.AllowWAN {
		// A port of its own for the internet, where everybody gives the
		// username and password. The one above is not touched by it.
		if s.ProxyUser == "" || s.ProxyPass == "" {
			return errors.New("WAN access needs a proxy username and password")
		}
		if s.WanPort == s.MixedPort {
			return fmt.Errorf("WAN access needs a port of its own: %d is the local port", s.WanPort)
		}
		wan := net.JoinHostPort(s.WanHost, strconv.Itoa(s.WanPort))
		sess.wan, err = inbound.ListenGuarded(wan, sess.dialer.DialContext, e.log.Warnf, &inbound.Guard{WAN: true, Everyone: true, Check: func(username, password string) bool {
			return subtle.ConstantTimeCompare([]byte(username), []byte(s.ProxyUser))&subtle.ConstantTimeCompare([]byte(password), []byte(s.ProxyPass)) == 1
		}})
		if err != nil {
			return fmt.Errorf("WAN access: listen on %s: %w", wan, err)
		}
		e.log.Infof("WAN access (SOCKS5 + HTTP, with a username and password) listening on %s", wan)
	}

	switch s.Mode {
	case config.ModeSystem:
		next := sysproxy.Settings{Host: "127.0.0.1", Port: s.MixedPort, Bypass: s.Bypass}
		sess.previousProxy = sysproxy.Snapshot(next)
		// From here on the setting counts as ours, so that it is undone
		// whether Set fails half way, the session ends, or the app crashes.
		sess.sysProxy = true
		if e.marker != "" {
			if data, err := json.Marshal(proxyMarker{Port: s.MixedPort, Previous: sess.previousProxy}); err == nil {
				_ = os.WriteFile(e.marker, data, 0o600)
			}
		}
		if err := sysproxy.Set(next); err != nil {
			return fmt.Errorf("set system proxy: %w", err)
		}
		e.log.Infof("system proxy set to 127.0.0.1:%d", s.MixedPort)
	case config.ModeTun:
		// The Xray core connects to its servers itself; the leak guard must
		// let it, like Netro.
		var exempt []string
		for _, hop := range hops {
			if hop.Type == config.ProxyXray {
				exempt = append(exempt, xray.Binary(e.xrayDir))
				break
			}
		}
		sess.tun, err = tunnel.Start(tunnel.Options{
			Exempt:      exempt,
			GuardState:  e.guardState,
			Monitor:     sess.monitor,
			Dialer:      sess.dialer,
			Resolver:    resolver,
			Log:         e.log,
			MTU:         s.Tun.MTU,
			IPv6:        s.Tun.IPv6,
			StrictRoute: s.Tun.StrictRoute,
		})
		if err != nil {
			if !privilege.Elevated() {
				return fmt.Errorf("%w. %s", err, privilege.Hint())
			}
			return err
		}
		sess.info.TunName = sess.tun.Name()
		e.log.Infof("TUN device %s is up, DNS via %s over the proxy, direct names via %s", sess.tun.Name(), s.Tun.DNS, strings.Join(directDNS, ", "))
	}

	e.log.Infof("connected through %s proxy %s:%d, rules: %s", p.Type, p.Host, p.Port, rules.Name)
	e.session = sess
	ok = true
	return nil
}

// UpdateRules switches a running session to another rule set without
// reconnecting; open connections carry on as they are. It does nothing when
// idle.
func (e *Engine) UpdateRules(rules config.RuleSet) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.session == nil {
		return nil
	}
	router, err := route.New(withRules(e.session.extra, rules))
	if err != nil {
		return fmt.Errorf("rule set %q: %w", rules.Name, err)
	}
	e.session.dialer.SetRouter(router)
	e.log.Infof("rules: %s (%d rules)", rules.Name, len(rules.Rules))
	return nil
}

// DialContext opens a connection the way the running session would (through
// the rules, and in TUN mode around the tunnel). It fails when idle.
func (e *Engine) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	e.mu.Lock()
	sess := e.session
	e.mu.Unlock()
	if sess == nil {
		return nil, errors.New("not connected")
	}
	return sess.dialer.DialContext(ctx, network, address)
}

// fallbackDirectDNS is used when the system has no usable DNS server of its
// own (for example only a loopback resolver).
const fallbackDirectDNS = "223.5.5.5"

// directDNSServers returns the servers for split DNS and whether they came
// from the system (auto) rather than from the setting.
func (e *Engine) directDNSServers(configured string) (servers []string, auto bool) {
	if configured = strings.TrimSpace(configured); configured != "" {
		return []string{configured}, false
	}
	found, err := systemDNS()
	if err != nil {
		e.log.Warnf("system DNS servers unavailable (%v); using %s for direct names", err, fallbackDirectDNS)
		return []string{fallbackDirectDNS}, true
	}
	return found, true
}

// Stop ends the session. It is a no-op when idle.
func (e *Engine) Stop() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.session == nil {
		return nil
	}
	err := e.teardown(e.session)
	e.session = nil
	e.log.Infof("disconnected")
	return err
}

// teardown releases everything a (possibly half-built) session holds, in
// reverse order of creation. The network is restored first so a failure
// further down cannot leave the machine offline.
func (e *Engine) teardown(s *session) error {
	var errs []error
	if s.dnsWatch != nil {
		s.dnsWatch.stop()
	}
	if s.tun != nil {
		if err := s.tun.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close tun: %w", err))
		}
	}
	if s.sysProxy {
		if err := sysproxy.Restore(s.previousProxy); err != nil {
			errs = append(errs, fmt.Errorf("restore system proxy: %w", err))
		} else if e.marker != "" {
			_ = os.Remove(e.marker)
		}
	}
	if s.wan != nil {
		s.wan.Close()
	}
	if s.server != nil {
		s.server.Close()
	}
	if s.monitor != nil {
		s.monitor.Close()
	}
	if s.way != nil {
		s.way.close()
	}
	return errors.Join(errs...)
}

// xrayRules are the rules that let the Xray core reach its servers in TUN
// mode. Its connections are captured like any program's, and sending them
// to the proxy would send them back to the core itself. Named servers are
// matched by name, which also makes their names resolve directly.
func (e *Engine) xrayRules(o *xray.Outline) []config.Rule {
	var rules []config.Rule
	for _, server := range o.Servers {
		if ip, err := netip.ParseAddr(server); err == nil {
			rules = append(rules, config.Rule{Type: config.RuleIPCIDR, Value: netip.PrefixFrom(ip, ip.BitLen()).String(), Action: config.ActionDirect})
		} else {
			rules = append(rules, config.Rule{Type: config.RuleDomain, Value: server, Action: config.ActionDirect})
		}
	}
	// Whatever else the core connects to (a configuration can hold more
	// than the servers found above).
	if process.Supported {
		rules = append(rules, config.Rule{Type: config.RuleProcessPath, Value: xray.Binary(e.xrayDir), Action: config.ActionDirect})
	}
	return rules
}

// withRules returns rules with first put before its own.
func withRules(first []config.Rule, rules config.RuleSet) config.RuleSet {
	if len(first) > 0 {
		rules.Rules = append(append([]config.Rule{}, first...), rules.Rules...)
	}
	return rules
}

// Probe is like the function of that name, for every type of server. hops
// are the servers of a node chain (see Options.Hops). Where Xray cores are
// needed, those of the session are used when it runs through the very same
// servers; otherwise cores are started for the occasion.
func (e *Engine) Probe(ctx context.Context, p config.Profile, hops []config.Profile) (time.Duration, error) {
	hops, err := hopsOf(p, hops)
	if err != nil {
		return 0, err
	}
	if len(hops) == 1 && hops[0].Type != config.ProxyXray {
		return Probe(ctx, hops[0])
	}
	e.mu.Lock()
	sess := e.session
	e.mu.Unlock()
	if sess != nil && sess.way != nil && sameHops(sess.way.hops, hops) {
		return probe(ctx, sess.way.dialer)
	}
	w, err := e.open(hops, "", nil, func(string, ...any) {})
	if err != nil {
		return 0, err
	}
	defer w.close()
	return probe(ctx, w.dialer)
}

// XrayDir is where the Xray core is kept.
func (e *Engine) XrayDir() string { return e.xrayDir }

// Probe measures how long an HTTP round trip through the profile's proxy
// takes. It works whether or not a session is running.
func Probe(ctx context.Context, p config.Profile) (time.Duration, error) {
	if err := p.Validate(); err != nil {
		return 0, err
	}
	dialer, err := outbound.New(p, "", nil)
	if err != nil {
		return 0, err
	}
	return probe(ctx, dialer)
}

// probe times one HTTP round trip through dialer.
func probe(ctx context.Context, dialer outbound.Dialer) (time.Duration, error) {
	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", "www.gstatic.com:80")
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	if d, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(d)
	}
	if _, err := conn.Write([]byte("HEAD /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nConnection: close\r\n\r\n")); err != nil {
		return 0, err
	}
	var head [12]byte // "HTTP/1.1 204"
	if _, err := readFull(conn, head[:]); err != nil {
		return 0, fmt.Errorf("no reply through proxy: %w", err)
	}
	if string(head[:5]) != "HTTP/" {
		return 0, errors.New("unexpected reply through proxy")
	}
	return time.Since(start), nil
}

func readFull(c net.Conn, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		m, err := c.Read(b[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// resolveHost returns an IP for host, preferring IPv4.
func resolveHost(host string) (netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap(), nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, ip := range ips {
		if ip.Unmap().Is4() {
			return ip.Unmap(), nil
		}
	}
	if len(ips) == 0 {
		return netip.Addr{}, errors.New("no address found")
	}
	return ips[0], nil
}

// countingDialer accounts traffic and open connections.
type countingDialer struct {
	*route.Dialer
	engine *Engine
}

func (d *countingDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return d.DialNamed(ctx, network, address, "")
}

func (d *countingDialer) DialNamed(ctx context.Context, network, address, sniffed string) (net.Conn, error) {
	conn, err := d.Dialer.DialNamed(ctx, network, address, sniffed)
	if err != nil {
		return nil, err
	}
	d.engine.connections.Add(1)
	return &countingConn{Conn: conn, engine: d.engine}, nil
}

func (d *countingDialer) ListenPacketTo(ctx context.Context, destination netip.AddrPort, sniffed string) (outbound.PacketConn, error) {
	pc, err := d.Dialer.ListenPacketTo(ctx, destination, sniffed)
	if err != nil {
		return nil, err
	}
	return &countingPacketConn{PacketConn: pc, engine: d.engine}, nil
}

type countingConn struct {
	net.Conn
	engine *Engine
	closed atomic.Bool
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.engine.download.Add(uint64(n))
	return n, err
}

func (c *countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.engine.upload.Add(uint64(n))
	return n, err
}

func (c *countingConn) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		c.engine.connections.Add(-1)
	}
	return c.Conn.Close()
}

func (c *countingConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

type countingPacketConn struct {
	outbound.PacketConn
	engine *Engine
}

func (c *countingPacketConn) ReadFrom(p []byte) (int, netip.AddrPort, error) {
	n, from, err := c.PacketConn.ReadFrom(p)
	c.engine.download.Add(uint64(n))
	return n, from, err
}

func (c *countingPacketConn) WriteTo(p []byte, to netip.AddrPort) (int, error) {
	n, err := c.PacketConn.WriteTo(p, to)
	c.engine.upload.Add(uint64(n))
	return n, err
}
