package inbound

import (
	"net/netip"
	"sync"
	"time"
)

// Guessing the password of a port that is open to the internet is slowed
// down three ways:
//
//   - A wrong username or password is answered only after failDelay, which
//     holds a place among the handshakes in progress meanwhile.
//   - Of those there may be maxHandshakes at a time; beyond that new
//     connections that are to give a password are closed at once. With the
//     delay that bounds guessing to about maxHandshakes a second in all.
//   - A source that got it wrong freeFailures times in a row is turned away
//     unheard for a while, twice as long after each further failure, up to
//     maxBlock. A success clears its record. An IPv6 source counts by its
//     /64, which one machine usually has all of.
const (
	failDelay     = time.Second
	maxHandshakes = 256
	freeFailures  = 5
	firstBlock    = 2 * time.Second
	maxBlock      = 15 * time.Minute
	maxSources    = 4096 // records kept; the oldest goes first
)

// limiter is the record of a Guard that asks for passwords.
type limiter struct {
	mu        sync.Mutex
	sources   map[netip.Addr]*failures
	pending   int
	now       func() time.Time // time.Now, or a test's clock
	failDelay time.Duration    // 0: the constant failDelay; negative: none
}

type failures struct {
	count int
	until time.Time // turned away before this
	last  time.Time
}

func (l *limiter) clock() time.Time {
	if l.now != nil {
		return l.now()
	}
	return time.Now()
}

func sourceKey(a netip.Addr) netip.Addr {
	a = a.Unmap().WithZone("")
	if a.Is6() {
		if p, err := a.Prefix(64); err == nil {
			return p.Addr()
		}
	}
	return a
}

// blocked reports whether from is turned away for now.
func (l *limiter) blocked(from netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	f := l.sources[sourceKey(from)]
	return f != nil && l.clock().Before(f.until)
}

// begin takes a place among the handshakes in progress; release gives it
// back (once, however often it is called). ok is false when there is none.
func (l *limiter) begin() (release func(), ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.pending >= maxHandshakes {
		return nil, false
	}
	l.pending++
	return sync.OnceFunc(func() {
		l.mu.Lock()
		l.pending--
		l.mu.Unlock()
	}), true
}

// failed notes a wrong username or password from from.
func (l *limiter) failed(from netip.Addr) {
	key := sourceKey(from)
	l.mu.Lock()
	now := l.clock()
	if l.sources == nil {
		l.sources = map[netip.Addr]*failures{}
	}
	f := l.sources[key]
	if f == nil {
		if len(l.sources) >= maxSources {
			l.forgetOldest(now)
		}
		f = &failures{}
		l.sources[key] = f
	}
	f.count++
	f.last = now
	if over := f.count - freeFailures; over >= 0 {
		block := maxBlock
		if over < 20 && firstBlock<<over < maxBlock {
			block = firstBlock << over
		}
		f.until = now.Add(block)
	}
	delay := l.failDelay
	l.mu.Unlock()
	if delay == 0 {
		delay = failDelay
	}
	if delay > 0 {
		time.Sleep(delay)
	}
}

// succeeded clears the record of from.
func (l *limiter) succeeded(from netip.Addr) {
	l.mu.Lock()
	delete(l.sources, sourceKey(from))
	l.mu.Unlock()
}

// forgetOldest makes room: records that no longer turn anybody away and are
// old go first, otherwise the one that failed longest ago. The caller holds
// l.mu.
func (l *limiter) forgetOldest(now time.Time) {
	var oldest netip.Addr
	var at time.Time
	for key, f := range l.sources {
		if now.After(f.until) && now.Sub(f.last) > maxBlock {
			delete(l.sources, key)
			continue
		}
		if !oldest.IsValid() || f.last.Before(at) {
			oldest, at = key, f.last
		}
	}
	if len(l.sources) >= maxSources && oldest.IsValid() {
		delete(l.sources, oldest)
	}
}
