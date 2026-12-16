package engine

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"netro/internal/logx"
)

type nopDialer struct{}

func (nopDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	client, server := net.Pipe()
	go func() { <-time.After(time.Minute); server.Close() }()
	return client, nil
}

// When the network changes, the connections that are open are ended, and
// only those of the session that is running.
func TestInterruptClosesOpenConnections(t *testing.T) {
	e := New(logx.New(10), "")
	sess := &session{ended: make(chan struct{})}
	e.active.Store(sess)
	var conns []net.Conn
	for range 3 {
		c, _ := nopDialer{}.DialContext(context.Background(), "tcp", "x:1")
		cc := &countingConn{Conn: c, engine: e}
		e.connections.Add(1)
		e.track(cc)
		conns = append(conns, cc)
	}
	conns[0].Close() // closed before: no longer tracked
	if n := len(e.live); n != 2 {
		t.Fatalf("%d tracked, want 2", n)
	}

	e.interrupt(&session{}) // not the running one
	if len(e.live) != 2 {
		t.Fatal("a session that is not running ended connections")
	}
	e.interrupt(sess)
	if len(e.live) != 0 || e.connections.Load() != 0 {
		t.Fatalf("after the network changed: %d tracked, %d counted", len(e.live), e.connections.Load())
	}
	if _, err := conns[1].Write([]byte("x")); err == nil {
		t.Error("a connection still works after the network changed")
	}
}

// A core that was given up on is reported, while its session runs.
func TestCoreFailureIsReported(t *testing.T) {
	e := New(logx.New(10), "")
	failed := make(chan struct{})
	sess := &session{ended: make(chan struct{}), way: &way{failed: []<-chan struct{}{failed}}}
	e.active.Store(sess)
	reported := make(chan error, 1)
	e.OnFailure = func(err error) { reported <- err }
	e.watch(sess)
	close(failed)
	select {
	case err := <-reported:
		if err == nil {
			t.Error("reported without an error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a failed core was not reported")
	}

	// Once the session has ended, nothing is reported for it.
	failed2 := make(chan struct{})
	old := &session{ended: make(chan struct{}), way: &way{failed: []<-chan struct{}{failed2}}}
	e.watch(old)
	close(old.ended)
	close(failed2)
	select {
	case err := <-reported:
		t.Errorf("reported for an ended session: %v", errors.Unwrap(err))
	case <-time.After(200 * time.Millisecond):
	}
}
