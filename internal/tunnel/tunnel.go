//go:build windows || linux || darwin

// Package tunnel implements TUN mode on top of sing-tun, which hides the
// per-OS work (Wintun on Windows, utun on macOS, /dev/net/tun + netlink on
// Linux, and the routing tables of each).
//
// This file is shared by every supported OS. Nothing here may branch on
// runtime.GOOS; platform differences belong in sing-tun or in dedicated
// *_windows.go / *_linux.go / *_darwin.go files.
package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"netro/internal/dns"
	"netro/internal/logx"
	"netro/internal/outbound"
	"netro/internal/process"
	"netro/internal/relay"
	"netro/internal/sniff"
)

// Supported reports whether this build can create a TUN device.
const Supported = true

const (
	protoTCP = 6
	protoUDP = 17

	tcpDialTimeout = 15 * time.Second
	// sniffTimeout bounds the wait for the client's first bytes. TLS and
	// HTTP clients send them at once; this only delays protocols where the
	// client waits for the server.
	sniffTimeout = 300 * time.Millisecond
	// sniffMaxPackets bounds how many packets of a UDP flow are held back
	// while looking for the server name of a QUIC handshake.
	sniffMaxPackets = 4
	udpIdleTimeout  = 5 * time.Minute
)

// serverSpeaksFirst lists well-known ports of protocols whose client stays
// silent until the server greets it. Sniffing them would find nothing and
// cost the full timeout on every connection.
var serverSpeaksFirst = map[uint16]bool{
	21: true, 22: true, 23: true, 25: true, 110: true, 143: true, 587: true,
	2525: true, 3306: true, 5432: true, 5900: true, 6667: true,
}

var (
	inet4Address = netip.MustParsePrefix("172.19.0.1/30")
	inet6Address = netip.MustParsePrefix("fdfe:dcba:9876::1/126")
)

// Monitor tracks the default (physical) network interface. Sockets that
// carry proxied traffic must be bound to it, otherwise they would be routed
// back into the TUN device and loop forever.
type Monitor struct {
	finder  *control.DefaultInterfaceFinder
	network tun.NetworkUpdateMonitor
	iface   tun.DefaultInterfaceMonitor
}

// NewMonitor starts watching the OS routing table.
func NewMonitor(log *logx.Log) (*Monitor, error) {
	logger := singLogger{log}
	finder := control.NewDefaultInterfaceFinder()
	if err := finder.Update(); err != nil {
		return nil, fmt.Errorf("list network interfaces: %w", err)
	}
	network, err := tun.NewNetworkUpdateMonitor(logger)
	if err != nil {
		return nil, fmt.Errorf("create network monitor: %w", err)
	}
	// Registered first so the finder is fresh when the default-interface
	// monitor reacts to the same event.
	network.RegisterCallback(func() { _ = finder.Update() })
	iface, err := tun.NewDefaultInterfaceMonitor(network, logger, tun.DefaultInterfaceMonitorOptions{InterfaceFinder: finder})
	if err != nil {
		return nil, fmt.Errorf("create interface monitor: %w", err)
	}
	if err := network.Start(); err != nil {
		return nil, fmt.Errorf("start network monitor: %w", err)
	}
	if err := iface.Start(); err != nil {
		network.Close()
		return nil, fmt.Errorf("detect default interface: %w", err)
	}
	return &Monitor{finder: finder, network: network, iface: iface}, nil
}

// Control returns the socket hook that binds outgoing connections to the
// current default interface. Loopback destinations are left alone.
func (m *Monitor) Control() outbound.Control {
	return control.BindToInterfaceFunc(m.finder, func(network, address string) (string, int, error) {
		def := m.iface.DefaultInterface()
		if def == nil {
			return "", -1, tun.ErrNoRoute
		}
		return def.Name, def.Index, nil
	})
}

// OnNetworkChange registers fn to be called whenever the OS reports a change
// of its routes or links (cable plugged, Wi-Fi switched, VPN up or down). It
// fires in bursts and from the monitor's goroutine, so fn must return quickly.
func (m *Monitor) OnNetworkChange(fn func()) {
	m.network.RegisterCallback(fn)
}

// OnInterfaceChange registers fn to be called when traffic leaves by
// another network than before: the default interface is another one, or
// has other addresses (another Wi-Fi, a cable plugged in, a new DHCP
// lease). Connections made before are bound to the old one, or come from an
// address that is no longer there, and would hang until TCP gave up on
// them. Losing the network for a while and getting the same one back is not
// a change. fn is called from the monitor's goroutine.
func (m *Monitor) OnInterfaceChange(fn func()) {
	var mu sync.Mutex
	last := m.iface.DefaultInterface()
	m.iface.RegisterCallback(func(now *control.Interface, _ int) {
		if now == nil {
			return
		}
		mu.Lock()
		changed := last != nil && !sameNetwork(last, now)
		last = now
		mu.Unlock()
		if changed {
			fn()
		}
	})
}

// sameNetwork reports whether a and b are the same interface with the same
// addresses.
func sameNetwork(a, b *control.Interface) bool {
	if a.Index != b.Index || a.Name != b.Name || len(a.Addresses) != len(b.Addresses) {
		return false
	}
	for _, p := range a.Addresses {
		if !slices.Contains(b.Addresses, p) {
			return false
		}
	}
	return true
}

// Addresses returns the prefixes assigned to the TUN device. Anything inside
// them (such as a DNS server the OS lists for the device) is the tunnel
// itself, not the physical network.
func Addresses() []netip.Prefix {
	return []netip.Prefix{inet4Address, inet6Address}
}

// Close stops the monitor.
func (m *Monitor) Close() {
	m.iface.Close()
	m.network.Close()
}

// Dialer is where captured flows are sent. The implementation applies the
// routing rules, so the tunnel does not know or care whether a flow ends up
// proxied or direct.
type Dialer interface {
	// NeedsDomain reports whether knowing the host name of a connection can
	// change how it is routed. When it cannot, connections are not sniffed.
	NeedsDomain() bool
	// DialNamed opens a TCP stream to address; sniffed is the host name
	// found in the connection's first bytes, or "".
	DialNamed(ctx context.Context, network, address, sniffed string) (net.Conn, error)
	// UDPAllowed is asked before packets from one local address to one
	// destination are accepted. It runs on the packet path and must not
	// block. sniffed is the host name found in the first packet, or "".
	UDPAllowed(source, destination netip.AddrPort, sniffed string) bool
	// TCPDirect reports whether the rules send a TCP connection from
	// source to destination directly, by its address and program alone.
	TCPDirect(source, destination netip.AddrPort) bool
	// ListenPacketTo opens the transport for a UDP flow, which is everything
	// one local address sends; destination is where its first packet goes
	// and sniffed the host name found in its opening packets, or "". The
	// transport must route every packet by its own destination: one socket
	// can talk to hosts that are proxied and hosts that are not.
	ListenPacketTo(ctx context.Context, destination netip.AddrPort, sniffed string) (outbound.PacketConn, error)
}

// Options configures a Service.
type Options struct {
	Monitor  *Monitor
	Dialer   Dialer
	Resolver *dns.Resolver
	Log      *logx.Log
	MTU      int
	// IPv6 sends IPv6 traffic on like IPv4. Without it IPv6 is still
	// captured, and refused: left to the system, it would go out over the
	// physical network around the proxy.
	IPv6 bool
	// StrictRoute keeps traffic from going around the device: the routing
	// rules of sing-tun, and on Windows and macOS also the leak guard (see
	// guard.go).
	StrictRoute bool
	// Exempt lists programs (by path) that the leak guard lets go around
	// the device, besides Netro itself: those Netro runs, such as the Xray
	// core. (On macOS the guard exempts programs run as root instead.)
	Exempt []string
	// GuardState is a file where the leak guard notes rules that would
	// outlive a crash (macOS), for RecoverGuard. Empty: not noted.
	GuardState string
}

// Service is a running TUN device plus the userspace network stack that
// turns its packets back into connections.
type Service struct {
	cancel context.CancelFunc
	device tun.Tun
	stack  tun.Stack
	guard  *guard
	name   string
}

// Start creates the device, installs routes and begins forwarding.
func Start(opts Options) (*Service, error) {
	s, err := start(opts, true)
	if err == nil || opts.IPv6 {
		return s, err
	}
	// IPv6 is captured only to be refused. A system that cannot give the
	// device an IPv6 address usually has IPv6 turned off; then there is no
	// IPv6 to leak and the device can do without. Not so if some interface
	// does have an IPv6 address that reaches beyond the local link.
	if hasRoutableIPv6() {
		return nil, err
	}
	s, err2 := start(opts, false)
	if err2 != nil {
		return nil, err
	}
	opts.Log.Warnf("TUN device created without IPv6 (%v); this system has no routable IPv6 address", err)
	return s, nil
}

// hasRoutableIPv6 reports whether any interface has an IPv6 address other
// than loopback and link-local ones, that is, whether IPv6 traffic could
// leave this machine for the internet.
func hasRoutableIPv6() bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return true // cannot tell: assume the worst
	}
	for _, a := range addrs {
		prefix, err := netip.ParsePrefix(a.String())
		if err != nil {
			continue
		}
		ip := prefix.Addr()
		if ip.Is6() && !ip.Is4In6() && ip.IsGlobalUnicast() {
			return true
		}
	}
	return false
}

// start is Start with or without an IPv6 address (and so IPv6 routes) on
// the device.
func start(opts Options, withIPv6 bool) (*Service, error) {
	logger := singLogger{opts.Log}
	tunOptions := tun.Options{
		Name:             tun.CalculateInterfaceName("netro"),
		MTU:              uint32(opts.MTU),
		Inet4Address:     []netip.Prefix{inet4Address},
		AutoRoute:        true,
		StrictRoute:      opts.StrictRoute,
		InterfaceFinder:  opts.Monitor.finder,
		InterfaceMonitor: opts.Monitor.iface,
		Logger:           logger,
	}
	if withIPv6 {
		tunOptions.Inet6Address = []netip.Prefix{inet6Address}
	}

	device, err := tun.New(tunOptions)
	if err != nil {
		return nil, fmt.Errorf("create tun device: %w", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	h := &handler{ctx: ctx, dialer: opts.Dialer, resolver: opts.Resolver, log: opts.Log, ipv6: opts.IPv6}
	// An empty stack name lets sing-tun pick: "mixed" when built with the
	// with_gvisor tag, otherwise the dependency-free "system" stack.
	stack, err := tun.NewStack("", tun.StackOptions{
		Context:         ctx,
		Tun:             device,
		TunOptions:      tunOptions,
		UDPTimeout:      udpIdleTimeout,
		ICMPTimeout:     30 * time.Second,
		Handler:         h,
		Logger:          logger,
		InterfaceFinder: opts.Monitor.finder,
	})
	if err != nil {
		cancel()
		device.Close()
		return nil, fmt.Errorf("create network stack: %w", err)
	}
	if err := stack.Start(); err != nil {
		cancel()
		device.Close()
		return nil, fmt.Errorf("start network stack: %w", err)
	}
	// Routes are installed here; from now on the OS sends traffic to us.
	if err := device.Start(); err != nil {
		cancel()
		stack.Close()
		device.Close()
		return nil, fmt.Errorf("configure routes: %w", err)
	}
	name := tunOptions.Name
	if actual, err := device.Name(); err == nil && actual != "" {
		name = actual
	}
	var g *guard
	if opts.StrictRoute {
		g, err = startGuard(name, opts)
		if err != nil {
			cancel()
			stack.Close()
			device.Close()
			return nil, err
		}
	}
	return &Service{cancel: cancel, device: device, stack: stack, guard: g, name: name}, nil
}

// Name returns the interface name.
func (s *Service) Name() string { return s.name }

// Close removes the routes and destroys the device. The leak guard goes
// last, so that nothing slips around the device while it is taken down.
func (s *Service) Close() error {
	s.cancel()
	return errors.Join(s.stack.Close(), s.device.Close(), s.guard.Close())
}

// handler receives every flow captured by the TUN device.
type handler struct {
	ctx      context.Context
	dialer   Dialer
	resolver *dns.Resolver
	log      *logx.Log
	// ipv6: IPv6 traffic is sent on. Otherwise it is refused.
	ipv6 bool
}

// JudgeFlow is called for the first packet between a local address and a
// destination (protocol, source, destination), before anything is built.
// Every packet the device captures goes through here first.
func (h *handler) JudgeFlow(network uint8, source, destination netip.AddrPort, firstPacket []byte) tun.FlowVerdict {
	if network == protoUDP && destination.Port() == 53 {
		// Answered by our resolver, so also fine over IPv6.
		return tun.FlowVerdict{Action: tun.ActionHijackDNS}
	}
	if !h.ipv6 && destination.Addr().Is6() && !destination.Addr().Is4In6() {
		// IPv6 is not proxied. Refusing it (TCP reset, ICMPv6 unreachable)
		// makes programs fall back to IPv4 at once; WebRTC in particular
		// would otherwise reach STUN servers and peers over IPv6 directly.
		return tun.FlowVerdict{Action: tun.ActionReject}
	}
	if network == protoUDP {
		// A QUIC handshake names the site. When the name is already in
		// the first packet, a flow that a domain rule blocks (or sends to
		// a proxy without UDP) is refused right here.
		sniffed := ""
		if h.dialer.NeedsDomain() {
			var q sniff.QUIC
			sniffed, _ = q.Add(firstPacket)
		}
		if !h.dialer.UDPAllowed(source, destination, sniffed) {
			// Blocked by a rule, or bound for a proxy that cannot carry UDP.
			// Reject (ICMP unreachable) instead of dropping, so QUIC clients
			// fall back to TCP immediately.
			return tun.FlowVerdict{Action: tun.ActionReject}
		}
	}
	return tun.FlowVerdict{Action: tun.ActionAccept}
}

// NewDNSPacket answers one hijacked UDP DNS query.
func (h *handler) NewDNSPacket(payload []byte, source, destination M.Socksaddr, writer N.PacketWriter) {
	query := append([]byte(nil), payload...) // payload is only valid during the call
	go func() {
		reply, err := h.resolver.Exchange(h.ctx, query)
		if err != nil {
			if h.ctx.Err() != nil {
				return
			}
			h.log.Warnf("%v", err)
			// Said at once, so that the client does not sit out its own
			// timeout before it tries again.
			if reply = dns.ServFail(query); reply == nil {
				return
			}
		}
		// The reply must appear to come from the server the client asked.
		_ = writer.WritePacket(buf.As(dns.FitUDP(query, reply)), destination)
	}()
}

// answersTCP reports whether a TCP connection to port 53 is answered by our
// resolver. One that the rules send directly is not, unless it is for the
// device's own address: a proxy program on this machine that the rules let
// out directly makes such connections to carry our own queries to the
// remote DNS, and answering those with the resolver would send each query
// round again, until every query slot is taken and DNS stops.
func (h *handler) answersTCP(source, destination netip.AddrPort) bool {
	for _, p := range Addresses() {
		if p.Contains(destination.Addr().Unmap()) {
			return true
		}
	}
	return !h.dialer.TCPDirect(source, destination)
}

// NewConnectionEx proxies one captured TCP connection.
func (h *handler) NewConnectionEx(ctx context.Context, conn net.Conn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if destination.Port == 53 && h.answersTCP(source.AddrPort(), destination.AddrPort()) {
		// DNS over TCP, which clients fall back to when an answer is too
		// big for UDP (see dns.FitUDP): answered here like the UDP queries
		// are, not sent on to the address, which may be the device's own.
		h.resolver.ServeTCP(h.ctx, conn)
		if onClose != nil {
			onClose(nil)
		}
		return
	}
	// Find out which site this is for from the TLS SNI or HTTP Host header,
	// so that domain rules apply even to addresses we did not resolve.
	sniffed := ""
	if h.dialer.NeedsDomain() && !serverSpeaksFirst[destination.Port] {
		conn, sniffed = sniff.Peek(conn, sniffTimeout)
	}
	// Where the connection comes from is what process rules go by.
	dialCtx, cancel := context.WithTimeout(process.WithSource(h.ctx, "tcp", source.AddrPort()), tcpDialTimeout)
	up, err := h.dialer.DialNamed(dialCtx, "tcp", destination.String(), sniffed)
	cancel()
	if err != nil {
		if h.ctx.Err() == nil {
			h.log.Warnf("tun tcp %s: %v", destination, err)
		}
		conn.Close()
		if onClose != nil {
			onClose(err)
		}
		return
	}
	// The device going away does not end the connections made through it.
	stop := context.AfterFunc(h.ctx, func() {
		conn.Close()
		up.Close()
	})
	relay.Pipe(conn, up)
	stop()
	if onClose != nil {
		onClose(nil)
	}
}

// NewPacketConnectionEx carries one captured UDP flow: all that one local
// address sends, to whichever destinations. up routes each packet by its
// own destination (see Dialer.ListenPacketTo).
func (h *handler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	var closeErr error
	defer func() {
		conn.Close()
		if onClose != nil {
			onClose(closeErr)
		}
	}()

	// The route is chosen before anything is sent on, so the opening
	// packets are held until the QUIC handshake in them has given up the
	// server name (or turned out not to be one).
	sniffed, held, err := h.sniffPackets(conn)
	if err != nil {
		closeErr = err
		return
	}
	dialCtx, cancel := context.WithTimeout(process.WithSource(h.ctx, "udp", source.AddrPort()), tcpDialTimeout)
	up, err := h.dialer.ListenPacketTo(dialCtx, destination.AddrPort(), sniffed)
	cancel()
	if err != nil {
		closeErr = err
		if h.ctx.Err() == nil && !errors.Is(err, outbound.ErrUDPUnsupported) {
			h.log.Warnf("tun udp %s: %v", destination, err)
		}
		return
	}
	var once sync.Once
	closeBoth := func() {
		once.Do(func() {
			up.Close()
			conn.Close()
		})
	}
	defer closeBoth()
	// The flow ends after udpIdleTimeout without packets either way: one
	// that only sends (a stream, keepalives nobody answers) is still in use.
	var lastSent atomic.Int64
	lastSent.Store(time.Now().UnixNano())

	// proxy -> application
	go func() {
		defer closeBoth()
		headroom := N.CalculateFrontHeadroom(conn)
		data := make([]byte, 65535)
		for {
			_ = up.SetReadDeadline(time.Now().Add(udpIdleTimeout))
			n, from, err := up.ReadFrom(data)
			if errors.Is(err, os.ErrDeadlineExceeded) && time.Since(time.Unix(0, lastSent.Load())) < udpIdleTimeout {
				continue
			}
			if err != nil {
				return
			}
			packet := buf.NewSize(headroom + n)
			packet.Resize(headroom, 0)
			_, _ = packet.Write(data[:n])
			// WritePacket takes ownership of the buffer, also on failure.
			if err := conn.WritePacket(packet, M.SocksaddrFromNetIP(from)); err != nil {
				return
			}
		}
	}()

	// application -> proxy
	for _, p := range held {
		if !p.to.IsIP() {
			continue
		}
		if _, err := up.WriteTo(p.data, p.to.AddrPort()); err != nil {
			closeErr = err
			return
		}
	}
	for {
		packet := buf.NewPacket()
		to, err := conn.ReadPacket(packet)
		if err != nil {
			packet.Release()
			return
		}
		if to.IsIP() {
			_, err = up.WriteTo(packet.Bytes(), to.AddrPort())
			lastSent.Store(time.Now().UnixNano())
		}
		packet.Release()
		if err != nil {
			closeErr = err
			return
		}
	}
}

// heldPacket is a datagram read while sniffing, waiting to be sent on.
type heldPacket struct {
	data []byte
	to   M.Socksaddr
}

// sniffPackets reads the opening packets of a UDP flow and returns the
// server name of the QUIC handshake in them ("" if there is none), plus the
// packets it read. Anything that is not QUIC is recognised from its first
// packet, so only a QUIC hello that spans several packets makes this wait,
// and those packets are sent together. The name is that of the first
// packet's destination: holding stops at a packet for another one.
func (h *handler) sniffPackets(conn N.PacketConn) (string, []heldPacket, error) {
	if !h.dialer.NeedsDomain() {
		return "", nil, nil
	}
	var (
		q    sniff.QUIC
		held []heldPacket
	)
	defer conn.SetReadDeadline(time.Time{})
	for len(held) < sniffMaxPackets {
		if len(held) > 0 {
			_ = conn.SetReadDeadline(time.Now().Add(sniffTimeout))
		}
		packet := buf.NewPacket()
		to, err := conn.ReadPacket(packet)
		if err != nil {
			packet.Release()
			if len(held) > 0 && errors.Is(err, os.ErrDeadlineExceeded) {
				break
			}
			return "", nil, err
		}
		data := append([]byte(nil), packet.Bytes()...)
		packet.Release()
		held = append(held, heldPacket{data: data, to: to})
		if len(held) > 1 && to != held[0].to {
			break
		}
		if name, done := q.Add(data); done {
			return name, held, nil
		}
	}
	return "", held, nil
}

// singLogger adapts logx.Log to sing's logger interface. Trace and debug
// output from the packet path is dropped.
type singLogger struct{ log *logx.Log }

func (l singLogger) Trace(args ...any) {}
func (l singLogger) Debug(args ...any) {}
func (l singLogger) Info(args ...any)  { l.log.Infof("tun: %s", fmt.Sprint(args...)) }
func (l singLogger) Warn(args ...any)  { l.log.Warnf("tun: %s", fmt.Sprint(args...)) }
func (l singLogger) Error(args ...any) { l.log.Errorf("tun: %s", fmt.Sprint(args...)) }
func (l singLogger) Fatal(args ...any) { l.log.Errorf("tun: %s", fmt.Sprint(args...)) }
func (l singLogger) Panic(args ...any) { l.log.Errorf("tun: %s", fmt.Sprint(args...)) }
