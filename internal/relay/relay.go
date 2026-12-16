// Package relay copies bytes between two connections.
package relay

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// halfCloseLinger bounds how long one direction may stay silent after the
// other has finished, so abandoned half-open tunnels do not leak. A variable
// for the tests.
var halfCloseLinger = 2 * time.Minute

// writeStall bounds how long a write may wait for a receiver that has
// stopped taking data while its connection stays up (a hung program, a peer
// whose window stays shut). Reading such a side never fails, so without it
// both connections would be held for good. A variable for the tests.
var writeStall = 5 * time.Minute

var bufPool = sync.Pool{New: func() any { b := make([]byte, 32*1024); return &b }}

// Pipe relays data in both directions until both sides are done, then closes
// both connections. One side ending cleanly (EOF) leaves the other direction
// open; a side failing (reset, closed under us, timed out) ends both at once,
// because nobody is left to receive what the other direction carries.
func Pipe(a, b net.Conn) {
	var aDone, bDone atomic.Bool // the direction reading from a / from b has finished
	closeBoth := sync.OnceFunc(func() {
		a.Close()
		b.Close()
	})
	done := make(chan struct{})
	go func() {
		if !copyHalf(b, a, &aDone, &bDone) {
			closeBoth()
		}
		close(done)
	}()
	if !copyHalf(a, b, &bDone, &aDone) {
		closeBoth()
	}
	<-done
	closeBoth()
}

// copyHalf copies src to dst. When src ends cleanly it passes the EOF on to
// dst and reports true; the opposite direction then stays open for as long
// as data keeps flowing, plus halfCloseLinger.
func copyHalf(dst, src net.Conn, finished, otherFinished *atomic.Bool) bool {
	bp := bufPool.Get().(*[]byte)
	defer bufPool.Put(bp)
	buf := *bp
	var deadlineSet time.Time
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if otherFinished.Load() {
				// Still in use: the limit is on silence, not on duration.
				_ = src.SetReadDeadline(time.Now().Add(halfCloseLinger))
			}
			// Moved on as writes go through, not before every one of them.
			if now := time.Now(); now.Sub(deadlineSet) > writeStall/10 {
				_ = dst.SetWriteDeadline(now.Add(writeStall))
				deadlineSet = now
			}
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return false
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return false
		}
	}
	finished.Store(true)
	if cw, ok := dst.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	_ = dst.SetReadDeadline(time.Now().Add(halfCloseLinger))
	return true
}
