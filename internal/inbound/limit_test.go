package inbound

import (
	"net/netip"
	"testing"
	"time"
)

func TestLimiterBlocksRepeatedFailures(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	l := &limiter{now: func() time.Time { return now }, failDelay: -1}
	a := netip.MustParseAddr("203.0.113.7")
	for i := 1; i < freeFailures; i++ {
		l.failed(a)
		if l.blocked(a) {
			t.Fatalf("blocked after %d failures", i)
		}
	}
	l.failed(a)
	if !l.blocked(a) {
		t.Fatalf("not blocked after %d failures", freeFailures)
	}
	if l.blocked(netip.MustParseAddr("203.0.113.8")) {
		t.Error("another source was blocked too")
	}
	now = now.Add(firstBlock)
	if l.blocked(a) {
		t.Fatal("still blocked after the first wait")
	}
	// Each further failure doubles the wait.
	l.failed(a)
	now = now.Add(firstBlock)
	if !l.blocked(a) {
		t.Error("the second wait is not longer")
	}
	now = now.Add(firstBlock)
	if l.blocked(a) {
		t.Error("the second wait is more than doubled")
	}
	for range 40 {
		l.failed(a)
	}
	now = now.Add(maxBlock - time.Second)
	if !l.blocked(a) {
		t.Error("the wait is shorter than the maximum")
	}
	now = now.Add(2 * time.Second)
	if l.blocked(a) {
		t.Error("the wait is longer than the maximum")
	}
	l.succeeded(a)
	l.failed(a)
	if l.blocked(a) {
		t.Error("a success did not clear the record")
	}
}

// An IPv6 source counts by its /64.
func TestLimiterIPv6Prefix(t *testing.T) {
	l := &limiter{failDelay: -1}
	for i := range freeFailures {
		l.failed(netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: byte(i)}))
	}
	if !l.blocked(netip.MustParseAddr("2001:db8::ffff")) {
		t.Error("the /64 is not blocked")
	}
	if l.blocked(netip.MustParseAddr("2001:db8:0:1::1")) {
		t.Error("the next /64 is blocked too")
	}
}

func TestLimiterKeepsBoundedRecords(t *testing.T) {
	l := &limiter{failDelay: -1}
	for i := range maxSources + 100 {
		l.failed(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}))
	}
	if n := len(l.sources); n > maxSources {
		t.Errorf("%d records", n)
	}
}

func TestLimiterBoundsHandshakes(t *testing.T) {
	l := &limiter{}
	var releases []func()
	for range maxHandshakes {
		release, ok := l.begin()
		if !ok {
			t.Fatal("refused before the bound")
		}
		releases = append(releases, release)
	}
	if _, ok := l.begin(); ok {
		t.Fatal("more handshakes than the bound")
	}
	releases[0]()
	releases[0]() // a second call gives back nothing more
	if _, ok := l.begin(); !ok {
		t.Fatal("a place given back cannot be taken")
	}
	if _, ok := l.begin(); ok {
		t.Fatal("a place was given back twice")
	}
}
