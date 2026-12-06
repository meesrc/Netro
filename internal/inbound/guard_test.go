package inbound

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestGuardAccess(t *testing.T) {
	check := func(string, string) bool { return true }
	at := func(ip string) net.Addr { return &net.TCPAddr{IP: net.ParseIP(ip), Port: 1} }
	for _, c := range []struct {
		guard *Guard
		ip    string
		want  access
	}{
		{nil, "8.8.8.8", open},
		{&Guard{}, "127.0.0.1", open},
		{&Guard{}, "::1", open},
		{&Guard{LAN: true}, "192.168.1.20", open},
		{&Guard{LAN: true}, "10.0.0.5", open},
		{&Guard{LAN: true}, "::ffff:192.168.1.20", open},
		{&Guard{LAN: true}, "fe80::1", open},
		{&Guard{LAN: true}, "fd00::1", open},
		{&Guard{LAN: true}, "8.8.8.8", refused},
		{&Guard{LAN: true}, "100.64.0.9", refused},
		{&Guard{LAN: true}, "2001:4860::1", refused},
		{&Guard{LAN: true, WAN: true, Check: check}, "8.8.8.8", authenticated},
		{&Guard{LAN: true, WAN: true, Check: check}, "192.168.1.20", open},
		{&Guard{WAN: true, Check: check}, "192.168.1.20", authenticated},
		{&Guard{WAN: true, Check: check}, "127.0.0.1", open},
		{&Guard{WAN: true}, "8.8.8.8", refused}, // nothing to check with
		{&Guard{WAN: true, Everyone: true, Check: check}, "127.0.0.1", authenticated},
		{&Guard{WAN: true, Everyone: true, Check: check}, "192.168.1.20", authenticated},
	} {
		if got := c.guard.access(at(c.ip)); got != c.want {
			t.Errorf("%+v, %s: %d, want %d", c.guard, c.ip, got, c.want)
		}
	}
}

// guarded is a proxy that asks every client for admin / secret.
func guarded(t *testing.T) *Server {
	t.Helper()
	s, err := ListenGuarded("127.0.0.1:0", direct, t.Logf, &Guard{WAN: true, Everyone: true, Check: func(u, p string) bool { return u == "admin" && p == "secret" }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestGuardedHTTP(t *testing.T) {
	site := origin(t, func(c net.Conn, r *bufio.Reader) {
		for {
			req, err := http.ReadRequest(r)
			if err != nil {
				return
			}
			if req.Header.Get("Proxy-Authorization") != "" {
				t.Error("the password went on to the origin")
			}
			io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
		}
	})
	s := guarded(t)
	ask := func(c net.Conn, r *bufio.Reader, auth string) int {
		t.Helper()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprintf(c, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\n%s\r\n", site, site, auth)
		resp, err := http.ReadResponse(r, nil)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode == http.StatusProxyAuthRequired && !strings.HasPrefix(resp.Header.Get("Proxy-Authenticate"), "Basic") {
			t.Errorf("407 without a challenge: %v", resp.Header)
		}
		return resp.StatusCode
	}
	basic := func(u, p string) string {
		return "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(u+":"+p)) + "\r\n"
	}
	for name, auth := range map[string]string{"no password": "", "a wrong password": basic("admin", "nope"), "not Basic": "Proxy-Authorization: Bearer x\r\n"} {
		c, err := net.Dial("tcp", s.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		if code := ask(c, bufio.NewReader(c), auth); code != http.StatusProxyAuthRequired {
			t.Errorf("%s: %d", name, code)
		}
		c.Close()
	}
	c, err := net.Dial("tcp", s.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r := bufio.NewReader(c)
	if code := ask(c, r, basic("admin", "secret")); code != 200 {
		t.Fatalf("the right password: %d", code)
	}
	// The connection is that client's from then on.
	if code := ask(c, r, ""); code != 200 {
		t.Errorf("the next request on the connection: %d", code)
	}
}

func TestGuardedSOCKS5(t *testing.T) {
	site := origin(t, func(c net.Conn, r *bufio.Reader) {
		line, _ := r.ReadString('\n')
		io.WriteString(c, "got "+line)
	})
	s := guarded(t)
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
	login := func(c net.Conn, user, pass string) byte {
		t.Helper()
		c.Write([]byte{5, 2, 0, 2})
		if got := read(c, 2); got[1] != 2 {
			t.Fatalf("the method chosen: %v", got)
		}
		c.Write(append(append([]byte{1, byte(len(user))}, user...), append([]byte{byte(len(pass))}, pass...)...))
		return read(c, 2)[1]
	}

	// A client that cannot give a password is turned away.
	c := dial()
	c.Write([]byte{5, 1, 0})
	if got := read(c, 2); got[1] != 0xff {
		t.Errorf("without the method: %v", got)
	}
	if code := login(dial(), "admin", "nope"); code == 0 {
		t.Error("a wrong password was accepted")
	}
	c = dial()
	if code := login(c, "admin", "secret"); code != 0 {
		t.Fatalf("the right password: %d", code)
	}
	host, port, _ := net.SplitHostPort(site)
	var p int
	fmt.Sscan(port, &p)
	c.Write(append(append([]byte{5, 1, 0, 1}, net.ParseIP(host).To4()...), byte(p>>8), byte(p)))
	if got := read(c, 10); got[1] != 0 {
		t.Fatalf("connect: %v", got)
	}
	io.WriteString(c, "hello\n")
	if line, _ := bufio.NewReader(c).ReadString('\n'); line != "got hello\n" {
		t.Errorf("through the proxy: %q", line)
	}
}
