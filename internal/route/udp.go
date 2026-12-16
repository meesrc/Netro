package route

import (
	"context"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"netro/internal/config"
	"netro/internal/outbound"
	"netro/internal/sniff"
)

const (
	// udpOpenTimeout bounds opening a way out for a destination met in the
	// middle of a flow. The first one is bounded by the caller's context.
	udpOpenTimeout = 15 * time.Second
	// udpRetryAfter: a way out that could not be opened is not tried again
	// for this long. Packets that need it are dropped meanwhile.
	udpRetryAfter = 10 * time.Second
	// udpMaxRoutes bounds how many decisions a flow remembers: a
	// peer-to-peer program can talk to thousands of hosts from one socket.
	// Past it the decisions are forgotten and made again as packets come.
	udpMaxRoutes = 4096
	// udpQueue is how many received datagrams wait for the reader.
	udpQueue = 64
	// udpPending is how many datagrams wait for a way out that is being
	// opened; more are dropped.
	udpPending = 16
	// udpWriteFailures in a row make a way out count as broken: it is closed
	// and opened again by the next packet. (A socket whose network has gone
	// may fail every write without ever failing to read.)
	udpWriteFailures = 8
)

// The ways out of a UDP flow: one association with the proxy, and one
// direct socket per address family (a socket is bound to one).
const (
	wayProxy = iota
	wayDirect4
	wayDirect6
	wayCount
)

// ListenPacketTo opens the UDP transport for a flow whose first packet goes
// to destination; sniffed is the host name found in the flow's opening
// packets, or "".
//
// A flow is everything one local socket sends, and one socket may talk to
// many hosts: WebRTC asks STUN servers and tries its peers from the same
// socket, games and peer-to-peer programs do the same. So every destination
// is routed on its own, by the same rules as a connection to it, and a
// packet never takes the way that was chosen for another host. Otherwise a
// flow that began with a direct destination would send everything after it
// straight out, telling every later host, proxied or not, the real address.
//
// The way for the first destination is opened here, so that a flow which
// cannot start at all fails at once (ErrBlocked, ErrUDPUnsupported, or the
// proxy's error). Ways needed for later destinations are opened when their
// first packet comes. Packets whose destination is blocked, or whose way
// out is unavailable (a proxy without UDP, a failed association), are
// dropped.
func (d *Dialer) ListenPacketTo(ctx context.Context, destination netip.AddrPort, sniffed string) (outbound.PacketConn, error) {
	addr := destination.Addr().Unmap()
	action, _ := d.decideNamed(ctx, addr.String(), sniffed)
	way, ok := d.wayFor(action, addr.Is6())
	if !ok {
		if action == config.ActionBlock {
			return nil, ErrBlocked
		}
		return nil, outbound.ErrUDPUnsupported
	}
	pc, err := d.openWay(ctx, way)
	if err != nil {
		return nil, err
	}
	// Later ways are opened after the caller's context has ended. Its values
	// (where the flow comes from, for process rules) are still needed.
	flowCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	f := &udpFlow{
		d:      d,
		ctx:    flowCtx,
		cancel: cancel,
		in:     make(chan udpPacket, udpQueue),
		done:   make(chan struct{}),
		routes: map[netip.Addr]config.Action{addr: action},
	}
	f.attach(way, pc)
	return f, nil
}

// wayFor returns the way out for action and a destination of the given
// family; false means there is none (blocked, or a proxy without UDP).
func (d *Dialer) wayFor(action config.Action, ipv6 bool) (int, bool) {
	switch action {
	case config.ActionBlock:
		return 0, false
	case config.ActionDirect:
		if ipv6 {
			return wayDirect6, true
		}
		return wayDirect4, true
	default:
		return wayProxy, d.Proxy.SupportsUDP()
	}
}

func (d *Dialer) openWay(ctx context.Context, way int) (outbound.PacketConn, error) {
	switch way {
	case wayDirect4:
		return d.Direct.ListenPacket(ctx, false)
	case wayDirect6:
		return d.Direct.ListenPacket(ctx, true)
	default:
		return d.Proxy.ListenPacket(ctx)
	}
}

// udpFlow is the PacketConn of one UDP flow (see ListenPacketTo). Datagrams
// from all of its ways come out of ReadFrom in the order they arrive.
type udpFlow struct {
	d      *Dialer
	ctx    context.Context // carries the flow's origin; ends with the flow
	cancel context.CancelFunc
	in     chan udpPacket
	done   chan struct{}
	once   sync.Once

	deadline udpDeadline

	mu     sync.Mutex
	routes map[netip.Addr]config.Action
	ways   [wayCount]udpWay
}

type udpWay struct {
	pc       outbound.PacketConn // nil: not open
	failedAt time.Time           // when opening it last failed
	// opening is set while it is being opened; pending are the datagrams
	// that wait for it meanwhile.
	opening bool
	pending []udpPacket
	// failures counts the writes that failed in a row.
	failures int
}

type udpPacket struct {
	data []byte
	from netip.AddrPort
}

func (f *udpFlow) closed() bool {
	select {
	case <-f.done:
		return true
	default:
		return false
	}
}

// WriteTo sends p to to by the way the rules choose for to. A packet that
// may not or cannot be sent is dropped, and that is not an error: the other
// destinations of the flow carry on. The error is reserved for a closed flow.
func (f *udpFlow) WriteTo(p []byte, to netip.AddrPort) (int, error) {
	to = netip.AddrPortFrom(to.Addr().Unmap(), to.Port())
	i, pc, err := f.way(f.route(to.Addr(), p), to.Addr().Is6(), p, to)
	if err != nil {
		return 0, err
	}
	if pc == nil {
		return len(p), nil
	}
	_, err = pc.WriteTo(p, to)
	if err != nil && f.closed() {
		return 0, net.ErrClosed
	}
	// Unreachable host, packet too big and the like concern this one
	// destination, so a failure is no error. Only one failure after another
	// says that the way itself is broken.
	f.wrote(i, pc, err == nil)
	return len(p), nil
}

// wrote notes whether a write on way i (pc) went through, and closes the way
// after udpWriteFailures failures in a row.
func (f *udpFlow) wrote(i int, pc outbound.PacketConn, ok bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w := &f.ways[i]
	if w.pc != pc {
		return
	}
	if ok {
		w.failures = 0
		return
	}
	if w.failures++; w.failures >= udpWriteFailures {
		w.pc, w.failures = nil, 0
		pc.Close() // its read ends with it
	}
}

// route returns the action for packets to addr, deciding it on the first
// packet to that address. p is that packet: a QUIC handshake in it names the
// site, for domain rules.
func (f *udpFlow) route(addr netip.Addr, p []byte) config.Action {
	f.mu.Lock()
	action, ok := f.routes[addr]
	f.mu.Unlock()
	if ok {
		return action
	}
	sniffed := ""
	if f.d.NeedsDomain() {
		var q sniff.QUIC
		sniffed, _ = q.Add(p)
	}
	action, _ = f.d.decideNamed(f.ctx, addr.String(), sniffed)
	f.mu.Lock()
	if len(f.routes) >= udpMaxRoutes {
		clear(f.routes)
	}
	f.routes[addr] = action
	f.mu.Unlock()
	return action
}

// way returns the open way out for action (and its number). When it is not
// open, it is opened in the background, and p (to to) is kept to be sent
// once it is; nil is returned then, as when there is no way to use. Opening
// can take seconds (an association with the proxy), and the other ways of
// the flow must not wait for it. The error is only for a closed flow.
func (f *udpFlow) way(action config.Action, ipv6 bool, p []byte, to netip.AddrPort) (int, outbound.PacketConn, error) {
	i, ok := f.d.wayFor(action, ipv6)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed() {
		return 0, nil, net.ErrClosed
	}
	if !ok {
		return 0, nil, nil
	}
	w := &f.ways[i]
	if w.pc != nil {
		return i, w.pc, nil
	}
	if w.opening {
		if len(w.pending) < udpPending {
			w.pending = append(w.pending, udpPacket{data: append([]byte(nil), p...), from: to})
		}
		return 0, nil, nil
	}
	if !w.failedAt.IsZero() && time.Since(w.failedAt) < udpRetryAfter {
		return 0, nil, nil
	}
	w.opening = true
	w.pending = append(w.pending[:0], udpPacket{data: append([]byte(nil), p...), from: to})
	go f.open(i)
	return 0, nil, nil
}

// open opens way i and sends what waited for it.
func (f *udpFlow) open(i int) {
	// Close cancels f.ctx, which ends this wait.
	ctx, cancel := context.WithTimeout(f.ctx, udpOpenTimeout)
	pc, err := f.d.openWay(ctx, i)
	cancel()
	f.mu.Lock()
	w := &f.ways[i]
	pending := w.pending
	w.opening, w.pending = false, nil
	if err != nil || f.closed() {
		if err != nil {
			w.failedAt = time.Now()
		} else {
			pc.Close()
		}
		f.mu.Unlock()
		return
	}
	f.attach(i, pc)
	// Sent before anything that comes after them: f.mu keeps later writes
	// from finding the way before these are out. (Sending a datagram does
	// not wait.)
	for _, packet := range pending {
		if _, err := pc.WriteTo(packet.data, packet.from); err != nil {
			w.failures++
		}
	}
	f.mu.Unlock()
}

// attach makes pc the way out number i and starts receiving from it. The
// caller holds f.mu or is the only one to know f.
func (f *udpFlow) attach(i int, pc outbound.PacketConn) {
	f.ways[i].pc, f.ways[i].failedAt, f.ways[i].failures = pc, time.Time{}, 0
	go f.read(i, pc)
}

// read passes what arrives on way i to ReadFrom until the way fails. A failed
// way is forgotten, and the next packet that needs it opens a new one.
func (f *udpFlow) read(i int, pc outbound.PacketConn) {
	defer pc.Close()
	buf := make([]byte, 65535)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			f.mu.Lock()
			if f.ways[i].pc == pc {
				f.ways[i].pc = nil
			}
			f.mu.Unlock()
			return
		}
		packet := udpPacket{data: append([]byte(nil), buf[:n]...), from: from}
		select {
		case f.in <- packet:
		case <-f.done:
			return
		}
	}
}

// ReadFrom returns the next datagram that came back on any way out.
func (f *udpFlow) ReadFrom(p []byte) (int, netip.AddrPort, error) {
	for {
		if f.closed() {
			return 0, netip.AddrPort{}, net.ErrClosed
		}
		deadline, changed := f.deadline.get()
		var timer *time.Timer
		var expired <-chan time.Time
		if !deadline.IsZero() {
			wait := time.Until(deadline)
			if wait <= 0 {
				return 0, netip.AddrPort{}, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(wait)
			expired = timer.C
		}
		n, from, err, again := 0, netip.AddrPort{}, error(nil), false
		select {
		case packet := <-f.in:
			n, from = copy(p, packet.data), packet.from
		case <-f.done:
			err = net.ErrClosed
		case <-expired:
			err = os.ErrDeadlineExceeded
		case <-changed:
			again = true
		}
		if timer != nil {
			timer.Stop()
		}
		if !again {
			return n, from, err
		}
	}
}

func (f *udpFlow) SetReadDeadline(t time.Time) error {
	f.deadline.set(t)
	return nil
}

// Close ends the flow and every way out of it.
func (f *udpFlow) Close() error {
	f.once.Do(func() {
		f.cancel()
		close(f.done)
		f.mu.Lock()
		for i := range f.ways {
			if pc := f.ways[i].pc; pc != nil {
				pc.Close()
				f.ways[i].pc = nil
			}
		}
		f.mu.Unlock()
	})
	return nil
}

// udpDeadline is a read deadline that a blocked ReadFrom notices when it is
// moved.
type udpDeadline struct {
	mu      sync.Mutex
	t       time.Time
	changed chan struct{}
}

func (d *udpDeadline) get() (time.Time, <-chan struct{}) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.changed == nil {
		d.changed = make(chan struct{})
	}
	return d.t, d.changed
}

func (d *udpDeadline) set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.t = t
	if d.changed != nil {
		close(d.changed)
	}
	d.changed = make(chan struct{})
}
