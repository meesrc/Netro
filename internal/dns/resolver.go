// Package dns answers the DNS queries captured by the TUN device.
//
// Queries are forwarded as DNS-over-TCP through the upstream proxy, so the
// lookup happens at the proxy's location and works with proxies that cannot
// carry UDP (HTTP CONNECT). With split DNS (Resolver.Direct), names that the
// routing rules connect directly are instead asked from a server reached
// without the proxy. Answers are cached for their TTL.
package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// DialFunc opens a TCP stream through the proxy.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

const (
	queryTimeout = 8 * time.Second
	minTTL       = 30 * time.Second
	maxTTL       = 10 * time.Minute
	maxEntries   = 4096
	maxNames     = 16384
)

// Resolver forwards raw DNS messages and caches the replies.
type Resolver struct {
	dial   DialFunc
	server string
	// BlockAAAA answers AAAA questions with an empty result. It is enabled
	// when the tunnel does not capture IPv6, so that dual-stack hosts cannot
	// bypass the proxy over a native IPv6 route.
	BlockAAAA bool
	// Direct enables split DNS when set. Set it before the first Exchange.
	Direct *Direct

	mu    sync.Mutex
	cache map[string]cacheEntry
	// names maps every address handed out in an answer back to the name that
	// was asked for. The TUN device only sees addresses, so this is how
	// domain rules find out which site a connection is for.
	names map[netip.Addr]string
}

type cacheEntry struct {
	msg     []byte
	expires time.Time
}

// New returns a resolver that queries server ("1.1.1.1" or "1.1.1.1:53")
// through dial.
func New(dial DialFunc, server string) *Resolver {
	if _, _, err := net.SplitHostPort(server); err != nil {
		server = net.JoinHostPort(server, "53")
	}
	return &Resolver{dial: dial, server: server, cache: map[string]cacheEntry{}, names: map[netip.Addr]string{}}
}

// Exchange resolves one wire-format query and returns the wire-format reply.
func (r *Resolver) Exchange(ctx context.Context, query []byte) ([]byte, error) {
	if len(query) < 12 {
		return nil, errors.New("dns: short query")
	}
	key, qtype, qEnd := parseQuestion(query)
	if key != "" && r.BlockAAAA && qtype == dnsmessage.TypeAAAA {
		return emptyReply(query, qEnd), nil
	}
	if key != "" {
		if msg, ok := r.lookup(key); ok {
			msg[0], msg[1] = query[0], query[1] // restore the caller's ID
			r.remember(msg)
			return msg, nil
		}
	}

	caller := ctx
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()

	var reply []byte
	var err error
	if key != "" && r.Direct != nil && r.Direct.Match(questionName(key)) {
		// Split DNS: names that connect directly are resolved directly too,
		// so they get the answer meant for this network (the nearest CDN
		// node, intranet addresses) instead of the one meant for the proxy.
		reply, err = r.Direct.exchange(ctx, query)
		if err != nil && caller.Err() == nil {
			// An unreachable direct server must not take those sites down.
			// It has used up time, possibly all of it; the remote server
			// gets a full turn of its own.
			again, cancelAgain := context.WithTimeout(caller, queryTimeout)
			reply, err = exchangeTCP(again, r.dial, r.server, query)
			cancelAgain()
		}
	} else {
		reply, err = exchangeTCP(ctx, r.dial, r.server, query)
		if err != nil {
			err = fmt.Errorf("dns: reach %s through proxy: %w", r.server, err)
		}
	}
	if err != nil {
		return nil, err
	}

	if key != "" {
		if ttl, ok := replyTTL(reply); ok {
			r.store(key, reply, ttl)
		}
	}
	r.remember(reply)
	return reply, nil
}

// Direct is the second upstream of split DNS: a server reached without the
// proxy, used for the names Match selects.
type Direct struct {
	// servers are tried in order; each is "ip" or "ip:port". They can be
	// replaced while queries are running (the network may change).
	servers atomic.Pointer[[]string]
	// Dial opens a socket that bypasses the proxy (and, in TUN mode, the
	// tunnel). It is called with network "udp" and "tcp".
	Dial DialFunc
	// Match reports whether name (lower case, no trailing dot) is resolved
	// here.
	Match func(name string) bool
}

// SetServers replaces the servers to ask.
func (d *Direct) SetServers(servers []string) {
	servers = append([]string(nil), servers...)
	d.servers.Store(&servers)
}

// Servers returns the servers currently in use.
func (d *Direct) Servers() []string {
	if p := d.servers.Load(); p != nil {
		return *p
	}
	return nil
}

// A direct server that does not answer (the usual sign of having moved to
// another network) is given up on quickly, so that there is time left for
// the next one and for the fallback to the remote server.
const (
	directUDPTimeout    = 1500 * time.Millisecond
	directServerTimeout = 2 * time.Second
)

// exchange asks over UDP like any stub resolver, and over TCP when the
// answer is truncated or UDP gets no reply.
func (d *Direct) exchange(ctx context.Context, query []byte) ([]byte, error) {
	servers := d.Servers()
	if len(servers) == 0 {
		return nil, errors.New("dns: no direct server configured")
	}
	var errs []error
	for _, server := range servers {
		one, cancel := context.WithTimeout(ctx, directServerTimeout)
		reply, err := d.exchangeWith(one, server, query)
		cancel()
		if err == nil {
			return reply, nil
		}
		errs = append(errs, err)
		if ctx.Err() != nil {
			break
		}
	}
	return nil, errors.Join(errs...)
}

func (d *Direct) exchangeWith(ctx context.Context, server string, query []byte) ([]byte, error) {
	if _, _, err := net.SplitHostPort(server); err != nil {
		server = net.JoinHostPort(server, "53")
	}
	reply, err := exchangeUDP(ctx, d.Dial, server, query)
	if err == nil && reply[2]&0x02 == 0 { // TC bit clear
		return reply, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	reply, tcpErr := exchangeTCP(ctx, d.Dial, server, query)
	if tcpErr != nil {
		return nil, fmt.Errorf("dns: reach %s directly: %w", server, errors.Join(err, tcpErr))
	}
	return reply, nil
}

func exchangeUDP(ctx context.Context, dial DialFunc, server string, query []byte) ([]byte, error) {
	conn, err := dial(ctx, "udp", server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	deadline := time.Now().Add(directUDPTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		// Ignore anything that is not the answer to this query.
		if n >= 12 && buf[0] == query[0] && buf[1] == query[1] && buf[2]&0x80 != 0 {
			return buf[:n], nil
		}
	}
}

// exchangeTCP sends one query with the two-byte length framing of DNS over
// TCP.
func exchangeTCP(ctx context.Context, dial DialFunc, server string, query []byte) ([]byte, error) {
	conn, err := dial(ctx, "tcp", server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	deadline := time.Now().Add(queryTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)

	out := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(out, uint16(len(query)))
	copy(out[2:], query)
	if _, err := conn.Write(out); err != nil {
		return nil, err
	}
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return nil, fmt.Errorf("read reply: %w", err)
	}
	reply := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(conn, reply); err != nil {
		return nil, fmt.Errorf("read reply: %w", err)
	}
	if len(reply) < 12 {
		return nil, errors.New("short reply")
	}
	return reply, nil
}

// questionName extracts the lower-case name, without the trailing dot, from
// a cache key built by parseQuestion.
func questionName(key string) string {
	name, _, _ := strings.Cut(key, "|")
	return strings.TrimSuffix(strings.ToLower(name), ".")
}

// Flush drops every cached answer. Used when the network changes: answers
// from the previous network (intranet names, nearest CDN nodes) may be wrong
// on the new one.
func (r *Resolver) Flush() {
	r.mu.Lock()
	defer r.mu.Unlock()
	clear(r.cache)
}

// NameFor returns the host name whose lookup produced ip, or "" if the
// address did not come from one of our answers.
func (r *Resolver) NameFor(ip netip.Addr) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.names[ip.Unmap()]
}

// remember records the addresses in a reply under the name that was asked.
func (r *Resolver) remember(reply []byte) {
	var p dnsmessage.Parser
	if _, err := p.Start(reply); err != nil {
		return
	}
	q, err := p.Question()
	if err != nil {
		return
	}
	if err := p.SkipAllQuestions(); err != nil {
		return
	}
	name := strings.TrimSuffix(strings.ToLower(q.Name.String()), ".")
	var addrs []netip.Addr
	for {
		h, err := p.AnswerHeader()
		if err != nil {
			break
		}
		switch h.Type {
		case dnsmessage.TypeA:
			a, err := p.AResource()
			if err != nil {
				return
			}
			addrs = append(addrs, netip.AddrFrom4(a.A))
		case dnsmessage.TypeAAAA:
			a, err := p.AAAAResource()
			if err != nil {
				return
			}
			addrs = append(addrs, netip.AddrFrom16(a.AAAA))
		default:
			if err := p.SkipAnswer(); err != nil {
				return
			}
		}
	}
	if name == "" || len(addrs) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.names) >= maxNames {
		clear(r.names) // refilled by the next lookups, cached ones included
	}
	for _, a := range addrs {
		r.names[a] = name
	}
}

func (r *Resolver) lookup(key string) ([]byte, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.cache[key]
	if !ok {
		return nil, false
	}
	if time.Now().After(e.expires) {
		delete(r.cache, key)
		return nil, false
	}
	return append([]byte(nil), e.msg...), true
}

func (r *Resolver) store(key string, msg []byte, ttl time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.cache) >= maxEntries {
		now := time.Now()
		for k, e := range r.cache {
			if now.After(e.expires) {
				delete(r.cache, k)
			}
		}
		if len(r.cache) >= maxEntries {
			clear(r.cache)
		}
	}
	r.cache[key] = cacheEntry{msg: append([]byte(nil), msg...), expires: time.Now().Add(ttl)}
}

// parseQuestion returns a cache key for single-question queries, the
// question type, and the offset just past the question section. key is empty
// when the message cannot be cached.
func parseQuestion(msg []byte) (key string, qtype dnsmessage.Type, end int) {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil || h.Response {
		return "", 0, 0
	}
	q, err := p.Question()
	if err != nil {
		return "", 0, 0
	}
	if _, err := p.Question(); !errors.Is(err, dnsmessage.ErrSectionDone) {
		return "", 0, 0 // more than one question
	}
	// The question is name + QTYPE(2) + QCLASS(2) starting at offset 12.
	end = 12
	for end < len(msg) {
		l := int(msg[end])
		if l == 0 {
			end++
			break
		}
		if l&0xc0 != 0 { // compression pointers do not belong in a query
			return "", 0, 0
		}
		end += 1 + l
	}
	end += 4
	if end > len(msg) {
		return "", 0, 0
	}
	return fmt.Sprintf("%s|%d|%d", q.Name.String(), q.Type, q.Class), q.Type, end
}

// replyTTL returns how long a successful reply may be cached.
func replyTTL(msg []byte) (time.Duration, bool) {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil || h.RCode != dnsmessage.RCodeSuccess || h.Truncated {
		return 0, false
	}
	if err := p.SkipAllQuestions(); err != nil {
		return 0, false
	}
	ttl := maxTTL
	found := false
	for {
		rh, err := p.AnswerHeader()
		if err != nil {
			break
		}
		found = true
		if d := time.Duration(rh.TTL) * time.Second; d < ttl {
			ttl = d
		}
		if err := p.SkipAnswer(); err != nil {
			break
		}
	}
	if !found {
		return 0, false
	}
	return max(ttl, minTTL), true
}

// emptyReply builds a NOERROR reply with no records for query.
func emptyReply(query []byte, qEnd int) []byte {
	reply := append([]byte(nil), query[:qEnd]...)
	reply[2] = 0x80 | (query[2] & 0x01) // QR, keep RD
	reply[3] = 0x80                     // RA, RCODE 0
	for i := 6; i < 12; i++ {           // ANCOUNT, NSCOUNT, ARCOUNT = 0
		reply[i] = 0
	}
	return reply
}

// FitUDP returns reply as it may be sent in one datagram to whoever sent
// query: unchanged when it fits what the client said it accepts (512 bytes
// unless the query carries an EDNS size), otherwise cut down to the question
// with the "truncated" flag set, which makes the client ask again over TCP.
func FitUDP(query, reply []byte) []byte {
	limit := 512
	var p dnsmessage.Parser
	if _, err := p.Start(query); err == nil {
		_ = p.SkipAllQuestions()
		_ = p.SkipAllAnswers()
		_ = p.SkipAllAuthorities()
		for {
			h, err := p.AdditionalHeader()
			if err != nil {
				break
			}
			if h.Type == dnsmessage.TypeOPT {
				limit = max(limit, int(h.Class)) // the class field of OPT is the size
			}
			if p.SkipAdditional() != nil {
				break
			}
		}
	}
	limit = min(limit, 4096)
	if len(reply) <= limit || len(reply) < 12 {
		return reply
	}
	out := append([]byte(nil), reply[:12]...)
	out[2] |= 0x02 // TC
	for i := 4; i < 12; i++ {
		out[i] = 0
	}
	if _, _, qEnd := parseQuestion(query); qEnd > 12 && qEnd <= len(query) {
		out[5] = 1 // QDCOUNT
		out = append(out, query[12:qEnd]...)
	}
	return out
}
