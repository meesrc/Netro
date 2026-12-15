package inbound

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"netro/internal/outbound"
)

func TestOwnAddress(t *testing.T) {
	for address, want := range map[string]bool{
		"127.0.0.1:80":         true,
		"127.8.9.1:80":         true,
		"[::1]:80":             true,
		"[::ffff:127.0.0.1]:1": true,
		"0.0.0.0:80":           true,
		"localhost:80":         true,
		"LocalHost.:80":        true,
		"db.localhost:5432":    true,
		"192.168.1.1:80":       false,
		"example.com:443":      false,
		"notlocalhost:80":      false,
	} {
		if got := ownAddress(address); got != want {
			t.Errorf("%s: %v", address, got)
		}
	}
}

// A request head without an end is not read for ever.
func TestRequestHeadIsBounded(t *testing.T) {
	s := proxy(t)
	c, err := net.Dial("tcp", s.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	io.WriteString(c, "GET http://example.invalid/ HTTP/1.1\r\nX-Long: ")
	chunk := strings.Repeat("a", 8<<10)
	sent := 0
	for ; sent < 4<<20; sent += len(chunk) {
		if _, err := io.WriteString(c, chunk); err != nil {
			break // the proxy hung up
		}
	}
	if sent >= 4<<20 {
		// Everything was taken: only right if the connection is closed now.
		if _, err := c.Read(make([]byte, 1)); err == nil {
			t.Error("megabytes of header were accepted")
		}
	}
}

// A request head of ordinary size still works after a long one on another
// connection, and the bound is per request, not per connection.
func TestRequestHeadBoundIsPerRequest(t *testing.T) {
	site := origin(t, func(c net.Conn, r *bufio.Reader) {
		for {
			if _, err := http.ReadRequest(r); err != nil {
				return
			}
			io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
		}
	})
	s := proxy(t)
	c, err := net.Dial("tcp", s.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReader(c)
	// Each head is well over a third of the bound.
	for i := 0; i < 5; i++ {
		io.WriteString(c, "GET http://"+site+"/ HTTP/1.1\r\nHost: "+site+"\r\nX-Pad: "+strings.Repeat("a", 30<<10)+"\r\n\r\n")
		resp, err := http.ReadResponse(r, nil)
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("request %d: %d", i, resp.StatusCode)
		}
	}
}

// A client of HTTP/1.0 gets its answer without chunks, ended by the close.
func TestHTTP10ClientGetsNoChunks(t *testing.T) {
	site := origin(t, func(c net.Conn, r *bufio.Reader) {
		if _, err := http.ReadRequest(r); err != nil {
			return
		}
		io.WriteString(c, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n")
	})
	s := proxy(t)
	c, err := net.Dial("tcp", s.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	io.WriteString(c, "GET http://"+site+"/ HTTP/1.0\r\nHost: "+site+"\r\n\r\n")
	raw, _ := io.ReadAll(c)
	text := string(raw)
	if !strings.HasPrefix(text, "HTTP/1.0 200") || strings.Contains(strings.ToLower(text), "chunked") || !strings.HasSuffix(text, "\r\n\r\nhello") {
		t.Errorf("answer: %q", text)
	}
}

func TestSOCKS5Methods(t *testing.T) {
	s := proxy(t)
	dial := func() net.Conn {
		t.Helper()
		c, err := net.Dial("tcp", s.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		t.Cleanup(func() { c.Close() })
		return c
	}
	read := func(c net.Conn, n int) []byte {
		t.Helper()
		b := make([]byte, n)
		if _, err := io.ReadFull(c, b); err != nil {
			t.Fatal(err)
		}
		return b
	}
	// Only "username and password" on offer: taken, whatever they are.
	c := dial()
	c.Write([]byte{5, 1, 2})
	if got := read(c, 2); got[1] != 2 {
		t.Fatalf("method: %v", got)
	}
	c.Write([]byte{1, 1, 'u', 1, 'p'})
	if got := read(c, 2); got[1] != 0 {
		t.Fatalf("the sub-negotiation: %v", got)
	}
	// Neither method the proxy knows.
	c = dial()
	c.Write([]byte{5, 1, 1})
	if got := read(c, 2); got[1] != 0xff {
		t.Errorf("an unknown method: %v", got)
	}
	// A "name" that is more than a name goes nowhere.
	c = dial()
	c.Write([]byte{5, 1, 0})
	read(c, 2)
	name := "a\r\nX: y"
	c.Write(append(append([]byte{5, 1, 0, 3, byte(len(name))}, name...), 0, 80))
	if got := read(c, 10); got[1] == 0 {
		t.Error("a host name with a line break was connected to")
	}
}

// An origin whose answer has a head without an end is not buffered for ever:
// the client gets an error, and the proxy lets go of it.
func TestResponseHeadIsBounded(t *testing.T) {
	var sent atomic.Int64
	site := origin(t, func(c net.Conn, r *bufio.Reader) {
		if _, err := http.ReadRequest(r); err != nil {
			return
		}
		io.WriteString(c, "HTTP/1.1 200 OK\r\nX-Long: ")
		chunk := strings.Repeat("a", 8<<10)
		for sent.Load() < 256<<20 {
			if _, err := io.WriteString(c, chunk); err != nil {
				return // the proxy hung up, as it should
			}
			sent.Add(int64(len(chunk)))
		}
	})
	s := proxy(t)
	c, err := net.Dial("tcp", s.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	io.WriteString(c, "GET http://"+site+"/ HTTP/1.1\r\nHost: "+site+"\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("no answer: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("answer: %d", resp.StatusCode)
	}
	// What the sockets hold besides what was read is a few megabytes at most.
	if n := sent.Load(); n > 16<<20 {
		t.Errorf("%d MB of response head were read", n>>20)
	}
}

// fromAddr is a connection that seems to come from another machine.
type fromAddr struct {
	net.Conn
	from net.Addr
}

func (c fromAddr) RemoteAddr() net.Addr { return c.from }

// Another machine cannot reach this one through the proxy, neither by an
// address nor by a name that resolves to it.
func TestOtherMachinesCannotReachThisOne(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	s, err := Listen("127.0.0.1:0", (&outbound.Direct{}).DialContext, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	lan := fromAddr{a, &net.TCPAddr{IP: net.ParseIP("192.168.1.50"), Port: 40000}}
	local := fromAddr{a, &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 40000}}

	for _, host := range []string{"127.0.0.1", "localhost"} {
		target := net.JoinHostPort(host, port)
		if up, err := s.outboundDial(lan, target); err == nil {
			up.Close()
			t.Errorf("%s: another machine was connected to this one", target)
		} else if !errors.Is(err, outbound.ErrOwnAddress) {
			t.Errorf("%s: %v", target, err)
		}
		up, err := s.outboundDial(local, target)
		if err != nil {
			t.Errorf("%s from this machine: %v", target, err)
			continue
		}
		up.Close()
	}
}

// This machine's own interface addresses count as itself.
func TestOwnInterfaceAddress(t *testing.T) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Skip(err)
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() {
			address := net.JoinHostPort(n.IP.String(), "80")
			if !ownAddress(address) {
				t.Errorf("%s is not recognised as this machine", address)
			}
			return
		}
	}
	t.Skip("no address but loopback")
}
