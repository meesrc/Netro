package relay

import (
	"io"
	"net"
	"testing"
	"time"
)

// pair returns the two ends of a TCP connection over loopback.
func pair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close(); server.Close() })
	return client.(*net.TCPConn), server.(*net.TCPConn)
}

// piped returns a client and a server with a relay between them.
func piped(t *testing.T) (client, server *net.TCPConn, done chan struct{}) {
	client, a := pair(t)
	b, server := pair(t)
	done = make(chan struct{})
	go func() {
		Pipe(a, b)
		close(done)
	}()
	return client, server, done
}

// A client that has finished sending keeps receiving for as long as data
// flows, however long that is; only silence ends the connection.
func TestHalfCloseLastsWhileDataFlows(t *testing.T) {
	old := halfCloseLinger
	halfCloseLinger = 400 * time.Millisecond
	defer func() { halfCloseLinger = old }()

	client, server, done := piped(t)
	if _, err := client.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	_ = client.CloseWrite()
	if got, err := io.ReadAll(server); err != nil || string(got) != "request" {
		t.Fatalf("the server read %q, %v", got, err)
	}

	// Three times the limit, in pieces.
	const pieces = 12
	go func() {
		for range pieces {
			time.Sleep(100 * time.Millisecond)
			if _, err := server.Write([]byte("x")); err != nil {
				return
			}
		}
		// ... and then nothing, without closing.
	}()
	start := time.Now()
	got, _ := io.ReadAll(client)
	if len(got) != pieces {
		t.Errorf("the client received %d of %d pieces", len(got), pieces)
	}
	if took := time.Since(start); took < 1500*time.Millisecond || took > 4*time.Second {
		t.Errorf("the silent connection was closed after %v", took)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Error("the relay did not end")
	}
}

// One side breaking ends the other at once, not after the linger.
func TestFailureEndsBothSides(t *testing.T) {
	client, server, done := piped(t)
	if _, err := client.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(server, buf); err != nil {
		t.Fatal(err)
	}
	_ = client.SetLinger(0) // close with a reset
	client.Close()

	_ = server.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := server.Read(buf); err == nil {
		t.Error("the server side stayed open")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Error("the server side was not closed when the client broke off")
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Error("the relay did not end")
	}
}

// A receiver that stops taking data while its connection stays up does not
// hold the relay for good.
func TestStalledReceiverEndsRelay(t *testing.T) {
	old := writeStall
	writeStall = 500 * time.Millisecond
	defer func() { writeStall = old }()

	client, server, done := piped(t)
	_ = client.SetReadBuffer(4 << 10)
	// The server keeps sending; the client reads nothing.
	go func() {
		chunk := make([]byte, 64<<10)
		for {
			if _, err := server.Write(chunk); err != nil {
				return
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("the relay is still waiting on a receiver that takes nothing")
	}
}
