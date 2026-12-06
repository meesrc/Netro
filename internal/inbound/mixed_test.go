package inbound

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func direct(ctx context.Context, network, address string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, address)
}

// origin runs handle for every connection made to it.
func origin(t *testing.T, handle func(net.Conn, *bufio.Reader)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				handle(conn, bufio.NewReader(conn))
			}()
		}
	}()
	return ln.Addr().String()
}

func proxy(t *testing.T) *Server {
	t.Helper()
	s, err := Listen("127.0.0.1:0", direct, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// An origin that promises to keep the connection open and then closes it
// must not cost the client its next request.
func TestHTTPReusedUpstreamThatWentAway(t *testing.T) {
	var served atomic.Int32
	addr := origin(t, func(conn net.Conn, r *bufio.Reader) {
		if _, err := http.ReadRequest(r); err != nil {
			return
		}
		n := served.Add(1)
		fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n%d", n)
		// ... and hangs up without saying "Connection: close".
	})
	s := proxy(t)

	conn, err := net.Dial("tcp", s.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(conn)
	for i := 1; i <= 3; i++ {
		fmt.Fprintf(conn, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", addr, addr)
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 || string(body) != fmt.Sprint(i) {
			t.Fatalf("request %d: status %d, body %q", i, resp.StatusCode, body)
		}
		time.Sleep(50 * time.Millisecond) // let the origin's close arrive
	}
}

// A client asking for "100 Continue" is not kept waiting, and interim
// responses of the origin are not mistaken for the answer.
func TestHTTPInterimResponse(t *testing.T) {
	addr := origin(t, func(conn net.Conn, r *bufio.Reader) {
		for {
			req, err := http.ReadRequest(r)
			if err != nil {
				return
			}
			// An interim response of the origin's own.
			io.WriteString(conn, "HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n")
			body, _ := io.ReadAll(req.Body)
			fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), strings.ToUpper(string(body)))
		}
	})
	s := proxy(t)
	proxyURL, _ := url.Parse("http://" + s.Addr().String())
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		Proxy:                 http.ProxyURL(proxyURL),
		ExpectContinueTimeout: 5 * time.Second,
		MaxConnsPerHost:       1,
	}}
	start := time.Now()
	defer func() {
		if took := time.Since(start); took > 3*time.Second {
			t.Errorf("the client was kept waiting for the go-ahead: %v", took)
		}
	}()
	for _, word := range []string{"first", "second"} { // the second on the same connection
		req, _ := http.NewRequest("PUT", "http://"+addr+"/upload", strings.NewReader(word))
		req.Header.Set("Expect", "100-continue")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || string(body) != strings.ToUpper(word) {
			t.Errorf("%s: status %d, body %q", word, resp.StatusCode, body)
		}
	}
}

// Closing the server must not wait for origins that never answer, whichever
// way the client reached them.
func TestCloseDoesNotWaitForOrigins(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	addr := origin(t, func(conn net.Conn, r *bufio.Reader) { <-release })
	s, err := Listen("127.0.0.1:0", direct, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	for _, request := range []string{
		"GET http://" + addr + "/ HTTP/1.1\r\nHost: " + addr + "\r\n\r\n",
		"CONNECT " + addr + " HTTP/1.1\r\nHost: " + addr + "\r\n\r\n",
	} {
		conn, err := net.Dial("tcp", s.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		io.WriteString(conn, request)
	}
	time.Sleep(300 * time.Millisecond) // both are now waiting on the origin

	closed := make(chan struct{})
	go func() {
		s.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close is still waiting")
	}
}

// An origin that declines to switch protocols answers like any other, and
// the client's connection goes on being a proxy connection: its next request
// must go where that request says, not to the first origin.
func TestHTTPUpgradeDeclined(t *testing.T) {
	serve := func(name string) string {
		return origin(t, func(conn net.Conn, r *bufio.Reader) {
			for {
				req, err := http.ReadRequest(r)
				if err != nil {
					return
				}
				if req.Header.Get("User-Agent") != "" || req.Header.Get("Proxy-Authorization") != "" || req.URL.IsAbs() {
					name = "leaked:" + req.Header.Get("User-Agent") + req.Header.Get("Proxy-Authorization") + req.URL.String()
				}
				fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(name), name)
			}
		})
	}
	a, b := serve("a"), serve("b")
	s := proxy(t)
	conn, err := net.Dial("tcp", s.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(conn)
	ask := func(request string) string {
		t.Helper()
		io.WriteString(conn, request)
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		return string(body)
	}
	if got := ask("GET http://" + a + "/ HTTP/1.1\r\nHost: " + a + "\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\n\r\n"); got != "a" {
		t.Errorf("first request: %q", got)
	}
	if got := ask("GET http://" + b + "/secret HTTP/1.1\r\nHost: " + b + "\r\nProxy-Authorization: Basic eDp5\r\n\r\n"); got != "b" {
		t.Errorf("second request went to %q", got)
	}
}

// An origin that agrees gets the rest of the stream, both ways.
func TestHTTPUpgradeAccepted(t *testing.T) {
	addr := origin(t, func(conn net.Conn, r *bufio.Reader) {
		if _, err := http.ReadRequest(r); err != nil {
			return
		}
		io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: echo\r\nConnection: Upgrade\r\n\r\nwelcome ")
		io.Copy(conn, r)
	})
	s := proxy(t)
	conn, err := net.Dial("tcp", s.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(conn, "GET http://%s/ws HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\nping", addr, addr)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 101 {
		t.Fatalf("response: %v, %v", resp, err)
	}
	got := make([]byte, len("welcome ping"))
	if _, err := io.ReadFull(br, got); err != nil || string(got) != "welcome ping" {
		t.Errorf("after the switch: %q, %v", got, err)
	}
}

// A request that is not safe to repeat is not sent again on a new
// connection when the reused one turns out to be gone.
func TestHTTPDoesNotRepeatUnsafeRequests(t *testing.T) {
	var posts atomic.Int32
	addr := origin(t, func(conn net.Conn, r *bufio.Reader) {
		req, err := http.ReadRequest(r)
		if err != nil {
			return
		}
		if req.Method == "POST" {
			posts.Add(1)
			return // acted on it, then the connection died
		}
		io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
		// One more request is taken on this connection: the POST.
		if req, err := http.ReadRequest(r); err == nil && req.Method == "POST" {
			posts.Add(1)
		}
	})
	s := proxy(t)
	conn, err := net.Dial("tcp", s.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(conn)
	fmt.Fprintf(conn, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", addr, addr)
	if resp, err := http.ReadResponse(br, nil); err != nil || resp.StatusCode != 200 {
		t.Fatalf("GET: %v", err)
	}
	fmt.Fprintf(conn, "POST http://%s/pay HTTP/1.1\r\nHost: %s\r\nContent-Length: 0\r\n\r\n", addr, addr)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusBadGateway {
		t.Errorf("the failed POST was answered with %v, %v", resp, err)
	}
	time.Sleep(200 * time.Millisecond)
	if n := posts.Load(); n != 1 {
		t.Errorf("the origin received the POST %d times", n)
	}
}

// A connection whose dial finishes while the server is closing must not
// freeze the close.
func TestCloseWhileDialing(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	a, b := net.Pipe()
	defer b.Close()
	slowDial := func(ctx context.Context, network, address string) (net.Conn, error) {
		close(entered)
		<-release // returns a connection after the server has begun to close
		return a, nil
	}
	s, err := Listen("127.0.0.1:0", slowDial, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", s.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	io.WriteString(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	<-entered
	closed := make(chan struct{})
	go func() {
		s.Close()
		close(closed)
	}()
	time.Sleep(200 * time.Millisecond)
	close(release)
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close never returned")
	}
}
