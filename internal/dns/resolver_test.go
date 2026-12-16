package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func buildQuery(t *testing.T, id uint16, name string, typ dnsmessage.Type) []byte {
	t.Helper()
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET}},
	}
	raw, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// fakeServer answers every A query with 192.0.2.1 over DNS-over-TCP framing
// and counts how many queries reached it.
func fakeServer(t *testing.T, hits *atomic.Int32) DialFunc {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			var size [2]byte
			if _, err := io.ReadFull(server, size[:]); err != nil {
				return
			}
			raw := make([]byte, binary.BigEndian.Uint16(size[:]))
			if _, err := io.ReadFull(server, raw); err != nil {
				return
			}
			hits.Add(1)
			var q dnsmessage.Message
			if err := q.Unpack(raw); err != nil {
				return
			}
			q.Response, q.RecursionAvailable = true, true
			q.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 300},
				Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}},
			}}
			out, _ := q.Pack()
			frame := binary.BigEndian.AppendUint16(nil, uint16(len(out)))
			_, _ = server.Write(append(frame, out...))
		}()
		return client, nil
	}
}

func TestExchangeCachesAndKeepsID(t *testing.T) {
	var hits atomic.Int32
	r := New(fakeServer(t, &hits), "1.1.1.1")

	for _, id := range []uint16{0x1111, 0x2222} {
		reply, err := r.Exchange(context.Background(), buildQuery(t, id, "example.com.", dnsmessage.TypeA))
		if err != nil {
			t.Fatal(err)
		}
		var m dnsmessage.Message
		if err := m.Unpack(reply); err != nil {
			t.Fatal(err)
		}
		if m.ID != id {
			t.Fatalf("reply ID = %#x, want %#x", m.ID, id)
		}
		if len(m.Answers) != 1 {
			t.Fatalf("answers = %d, want 1", len(m.Answers))
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("upstream queried %d times, want 1 (second answer should be cached)", hits.Load())
	}
}

func TestBlockAAAA(t *testing.T) {
	var hits atomic.Int32
	r := New(fakeServer(t, &hits), "1.1.1.1:53")
	r.BlockAAAA = true

	reply, err := r.Exchange(context.Background(), buildQuery(t, 7, "example.com.", dnsmessage.TypeAAAA))
	if err != nil {
		t.Fatal(err)
	}
	var m dnsmessage.Message
	if err := m.Unpack(reply); err != nil {
		t.Fatalf("synthesised reply does not parse: %v", err)
	}
	if !m.Response || m.ID != 7 || m.RCode != dnsmessage.RCodeSuccess || len(m.Answers) != 0 || len(m.Questions) != 1 {
		t.Fatalf("unexpected reply: %+v", m)
	}
	if hits.Load() != 0 {
		t.Fatal("AAAA query must not reach the upstream server")
	}
}

// udpServer answers every query with 192.0.2.2 over plain UDP.
func udpServer(t *testing.T, hits *atomic.Int32) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			hits.Add(1)
			var q dnsmessage.Message
			if err := q.Unpack(buf[:n]); err != nil {
				continue
			}
			q.Response = true
			q.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 300},
				Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 2}},
			}}
			out, _ := q.Pack()
			_, _ = pc.WriteTo(out, from)
		}
	}()
	return pc.LocalAddr().String()
}

func answer(t *testing.T, r *Resolver, name string) [4]byte {
	t.Helper()
	reply, err := r.Exchange(context.Background(), buildQuery(t, 9, name, dnsmessage.TypeA))
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	var m dnsmessage.Message
	if err := m.Unpack(reply); err != nil || len(m.Answers) != 1 {
		t.Fatalf("%s: bad reply (%v): %+v", name, err, m)
	}
	return m.Answers[0].Body.(*dnsmessage.AResource).A
}

func TestSplitDNS(t *testing.T) {
	var remote, direct atomic.Int32
	r := New(fakeServer(t, &remote), "1.1.1.1")
	var d net.Dialer
	r.Direct = &Direct{
		Dial:  d.DialContext,
		Match: func(name string) bool { return name == "www.example.cn" },
	}
	r.Direct.SetServers([]string{"127.0.0.1:1", udpServer(t, &direct)}) // the first one is dead

	if got := answer(t, r, "WWW.Example.CN."); got != [4]byte{192, 0, 2, 2} {
		t.Errorf("matched name answered by %v, want the direct server", got)
	}
	if got := answer(t, r, "example.com."); got != [4]byte{192, 0, 2, 1} {
		t.Errorf("other name answered by %v, want the remote server", got)
	}
	if direct.Load() != 1 || remote.Load() != 1 {
		t.Errorf("direct=%d remote=%d queries, want 1 and 1", direct.Load(), remote.Load())
	}
	// The address is remembered under the name, for domain rules in TUN mode.
	if name := r.NameFor(netip.AddrFrom4([4]byte{192, 0, 2, 2})); name != "www.example.cn" {
		t.Errorf("NameFor = %q", name)
	}
}

func TestSplitDNSFallsBackToRemote(t *testing.T) {
	var remote atomic.Int32
	r := New(fakeServer(t, &remote), "1.1.1.1")
	r.Direct = &Direct{
		Dial: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("network is unreachable")
		},
		Match: func(string) bool { return true },
	}
	r.Direct.SetServers([]string{"192.0.2.53"})
	if got := answer(t, r, "example.cn."); got != [4]byte{192, 0, 2, 1} {
		t.Errorf("answered by %v, want the remote server as fallback", got)
	}
}

// A direct server that swallows queries (the old network's DNS after moving
// to another one) is given up on in time for the remote server to answer.
func TestSplitDNSFallsBackWhenDirectIsSilent(t *testing.T) {
	var hits atomic.Int32
	r := New(fakeServer(t, &hits), "1.1.1.1")
	silent := func(ctx context.Context, network, address string) (net.Conn, error) {
		if network == "tcp" {
			<-ctx.Done() // a connection attempt nobody answers
			return nil, ctx.Err()
		}
		client, server := net.Pipe()
		go func() { _, _ = io.Copy(io.Discard, server) }()
		t.Cleanup(func() { server.Close() })
		return client, nil
	}
	r.Direct = &Direct{Dial: silent, Match: func(string) bool { return true }}
	r.Direct.SetServers([]string{"192.0.2.53", "192.0.2.54"})

	start := time.Now()
	if got := answer(t, r, "silent.example."); got != [4]byte{192, 0, 2, 1} {
		t.Errorf("answer %v", got)
	}
	if took := time.Since(start); took > queryTimeout {
		t.Errorf("took %v", took)
	}
	if hits.Load() != 1 {
		t.Errorf("the remote server was asked %d times", hits.Load())
	}
}

func TestFitUDP(t *testing.T) {
	big := func(query []byte) []byte {
		var m dnsmessage.Message
		if err := m.Unpack(query); err != nil {
			t.Fatal(err)
		}
		m.Response = true
		m.Additionals = nil
		for i := range 60 {
			m.Answers = append(m.Answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, byte(i)}},
			})
		}
		out, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	plain := buildQuery(t, 7, "many.example.", dnsmessage.TypeA)
	reply := big(plain)
	if len(reply) <= 512 {
		t.Fatalf("the test reply is only %d bytes", len(reply))
	}

	cut := FitUDP(plain, reply)
	var m dnsmessage.Message
	if err := m.Unpack(cut); err != nil {
		t.Fatal(err)
	}
	if len(cut) > 512 || !m.Truncated || !m.Response || m.ID != 7 || len(m.Answers) != 0 || len(m.Questions) != 1 || m.Questions[0].Name.String() != "many.example." {
		t.Errorf("cut to %d bytes: %+v", len(cut), m.Header)
	}

	// A client that announces room for it gets the whole reply.
	var q dnsmessage.Message
	_ = q.Unpack(plain)
	var opt dnsmessage.ResourceHeader
	_ = opt.SetEDNS0(4096, dnsmessage.RCodeSuccess, false)
	q.Additionals = []dnsmessage.Resource{{Header: opt, Body: &dnsmessage.OPTResource{}}}
	edns, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if got := FitUDP(edns, reply); len(got) != len(reply) {
		t.Errorf("with EDNS: %d of %d bytes", len(got), len(reply))
	}
	if small := reply[:100]; len(FitUDP(plain, small)) != 100 {
		t.Error("a reply that fits was changed")
	}
}

// The same question asked while it is on its way waits for that answer
// instead of asking again.
func TestExchangeMergesTheSameQuestion(t *testing.T) {
	var hits atomic.Int32
	release := make(chan struct{})
	serve := fakeServer(t, &hits)
	r := New(func(ctx context.Context, network, address string) (net.Conn, error) {
		<-release
		return serve(ctx, network, address)
	}, "1.1.1.1")
	const askers = 10
	errs := make(chan error, askers)
	for i := range askers {
		go func() {
			reply, err := r.Exchange(context.Background(), buildQuery(t, uint16(100+i), "same.example.", dnsmessage.TypeA))
			if err == nil && binary.BigEndian.Uint16(reply) != uint16(100+i) {
				err = errors.New("the reply carries another query's ID")
			}
			errs <- err
		}()
	}
	time.Sleep(100 * time.Millisecond)
	close(release)
	for range askers {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	if hits.Load() != 1 {
		t.Errorf("the server was asked %d times, want 1", hits.Load())
	}
}

// ttlOf returns the TTL of the first answer in reply.
func ttlOf(t *testing.T, reply []byte) uint32 {
	t.Helper()
	var m dnsmessage.Message
	if err := m.Unpack(reply); err != nil || len(m.Answers) == 0 {
		t.Fatalf("bad reply (%v): %+v", err, m)
	}
	return m.Answers[0].Header.TTL
}

// age makes every cached answer look as if it had been stored d ago.
func age(r *Resolver, d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, e := range r.cache {
		e.stored, e.expires = e.stored.Add(-d), e.expires.Add(-d)
		r.cache[k] = e
	}
}

// A cached answer counts its TTL down, and is found whatever the case of
// the name, with the question written back as it was asked.
func TestCachedAnswerTTLAndCase(t *testing.T) {
	var hits atomic.Int32
	r := New(fakeServer(t, &hits), "1.1.1.1")
	if _, err := r.Exchange(context.Background(), buildQuery(t, 1, "example.com.", dnsmessage.TypeA)); err != nil {
		t.Fatal(err)
	}
	age(r, 100*time.Second)
	reply, err := r.Exchange(context.Background(), buildQuery(t, 2, "ExAmple.COM.", dnsmessage.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 1 {
		t.Errorf("the server was asked %d times, want 1", hits.Load())
	}
	if ttl := ttlOf(t, reply); ttl != 200 {
		t.Errorf("TTL %d after 100 of 300 seconds, want 200", ttl)
	}
	var m dnsmessage.Message
	_ = m.Unpack(reply)
	if got := m.Questions[0].Name.String(); got != "ExAmple.COM." {
		t.Errorf("question %q, want it as asked", got)
	}
}

// When the server cannot be reached, an answer that has expired a short
// while ago is better than none.
func TestStaleAnswerWhenServerFails(t *testing.T) {
	var hits atomic.Int32
	var down atomic.Bool
	serve := fakeServer(t, &hits)
	r := New(func(ctx context.Context, network, address string) (net.Conn, error) {
		if down.Load() {
			return nil, errors.New("proxy unreachable")
		}
		return serve(ctx, network, address)
	}, "1.1.1.1")
	if _, err := r.Exchange(context.Background(), buildQuery(t, 1, "example.com.", dnsmessage.TypeA)); err != nil {
		t.Fatal(err)
	}
	down.Store(true)
	age(r, 10*time.Minute)
	reply, err := r.Exchange(context.Background(), buildQuery(t, 2, "example.com.", dnsmessage.TypeA))
	if err != nil {
		t.Fatalf("no stale answer: %v", err)
	}
	if ttl := ttlOf(t, reply); ttl != staleTTL {
		t.Errorf("stale TTL %d, want %d", ttl, staleTTL)
	}
	// Too old to be any use.
	age(r, staleFor)
	if _, err := r.Exchange(context.Background(), buildQuery(t, 3, "example.com.", dnsmessage.TypeA)); err == nil {
		t.Error("an answer expired for longer than staleFor was handed out")
	}
	// A failure is said as SERVFAIL.
	var m dnsmessage.Message
	query := buildQuery(t, 4, "example.com.", dnsmessage.TypeA)
	if err := m.Unpack(ServFail(query)); err != nil {
		t.Fatal(err)
	}
	if !m.Response || m.ID != 4 || m.RCode != dnsmessage.RCodeServerFailure || len(m.Questions) != 1 {
		t.Errorf("SERVFAIL: %+v", m)
	}
}

func TestServeTCP(t *testing.T) {
	var hits atomic.Int32
	r := New(fakeServer(t, &hits), "1.1.1.1")
	client, server := net.Pipe()
	go r.ServeTCP(context.Background(), server)
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	for _, id := range []uint16{5, 6} { // two on one connection
		query := buildQuery(t, id, "tcp.example.", dnsmessage.TypeA)
		if _, err := client.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(query))), query...)); err != nil {
			t.Fatal(err)
		}
		var size [2]byte
		if _, err := io.ReadFull(client, size[:]); err != nil {
			t.Fatal(err)
		}
		reply := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(client, reply); err != nil {
			t.Fatal(err)
		}
		var m dnsmessage.Message
		if err := m.Unpack(reply); err != nil || m.ID != id || len(m.Answers) != 1 {
			t.Errorf("reply %d (%v): %+v", id, err, m)
		}
	}
}

// Addresses of recent answers are known even after many others.
func TestNameForKeepsRecentNames(t *testing.T) {
	r := New(nil, "1.1.1.1")
	reply := func(name string, a [4]byte) []byte {
		m := dnsmessage.Message{
			Header:    dnsmessage.Header{Response: true},
			Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
			Answers: []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: a},
			}},
		}
		out, _ := m.Pack()
		return out
	}
	for i := range maxNames {
		r.remember(reply("n.example.", [4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}))
		if i == maxNames-1 {
			r.remember(reply("last.example.", [4]byte{192, 0, 2, 9}))
		}
	}
	if got := r.NameFor(netip.AddrFrom4([4]byte{192, 0, 2, 9})); got != "last.example" {
		t.Errorf("the latest answer's name is %q", got)
	}
	prev := maxNames - 2
	if got := r.NameFor(netip.AddrFrom4([4]byte{10, byte(prev >> 16), byte(prev >> 8), byte(prev)})); got != "n.example" {
		t.Errorf("a recent answer's name is %q", got)
	}
}
