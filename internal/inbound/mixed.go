// Package inbound implements the local "mixed" listener: one TCP port that
// accepts both SOCKS5 and HTTP proxy clients, told apart by the first byte.
package inbound

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"netro/internal/outbound"
	"netro/internal/process"
	"netro/internal/relay"
)

// DialFunc opens the outgoing side of a proxied connection.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// Logf receives diagnostics about failed requests.
type Logf func(format string, args ...any)

const (
	dialTimeout      = 15 * time.Second
	handshakeTimeout = 15 * time.Second
)

// Server is a running mixed listener.
type Server struct {
	ln    net.Listener
	dial  DialFunc
	logf  Logf
	guard *Guard // nil: everybody who reaches the listener may use it

	ctx    context.Context
	cancel context.CancelFunc
	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	wg     sync.WaitGroup
}

// Listen starts serving on addr ("127.0.0.1:7890"), for everybody who can
// reach it.
func Listen(addr string, dial DialFunc, logf Logf) (*Server, error) {
	return ListenGuarded(addr, dial, logf, nil)
}

// ListenGuarded starts serving on addr, for those the guard admits.
func ListenGuarded(addr string, dial DialFunc, logf Logf, guard *Guard) (*Server, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{ln: ln, dial: dial, logf: logf, guard: guard, ctx: ctx, cancel: cancel, conns: map[net.Conn]struct{}{}}
	s.wg.Add(1)
	go s.acceptLoop()
	return s, nil
}

// Addr returns the bound address.
func (s *Server) Addr() net.Addr { return s.ln.Addr() }

// Close stops accepting and tears down every active connection.
func (s *Server) Close() error {
	s.cancel()
	err := s.ln.Close()
	// Both ends of everything: a handler waiting for an origin server to
	// answer is only released by closing the outgoing connection.
	s.mu.Lock()
	open := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		open = append(open, c)
	}
	s.mu.Unlock()
	for _, c := range open {
		c.Close()
	}
	s.wg.Wait()
	return err
}

func (s *Server) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			if s.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		s.track(conn, true)
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer s.track(conn, false)
			defer conn.Close()
			s.serve(conn)
		}()
	}
}

func (s *Server) track(c net.Conn, add bool) {
	s.mu.Lock()
	if !add {
		delete(s.conns, c)
		s.mu.Unlock()
		return
	}
	s.conns[c] = struct{}{}
	late := s.ctx.Err() != nil
	s.mu.Unlock()
	// Arrived while the server was closing and missed its sweep. Closed
	// outside the lock: closing an upstream comes back here to untrack it.
	if late {
		c.Close()
	}
}

func (s *Server) serve(conn net.Conn) {
	level := s.guard.access(conn.RemoteAddr())
	if level == refused {
		return
	}
	_ = conn.SetReadDeadline(time.Now().Add(handshakeTimeout))
	meter := &metered{r: conn, left: -1}
	br := bufio.NewReader(meter)
	client := &peekedConn{Conn: conn, r: br, meter: meter}
	if level == authenticated {
		// Until it has said who it is, it holds one of the places of those
		// that are still to (see limit.go).
		release, ok := s.guard.limit.begin()
		if !ok {
			return
		}
		defer release()
		client.authDone = release
		if tcp, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
			client.from = tcp.AddrPort().Addr()
		}
	}
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	switch first[0] {
	case 0x05:
		s.serveSOCKS5(client, level == authenticated)
	case 0x04:
		// SOCKS4: reply "request rejected".
		_, _ = conn.Write([]byte{0x00, 0x5b, 0, 0, 0, 0, 0, 0})
	default:
		s.serveHTTP(client, level == authenticated)
	}
}

// outboundDial dials the target with the server's lifetime and a timeout.
// The client's address travels along, so that routing can tell which
// program the request comes from.
func (s *Server) outboundDial(client net.Conn, address string) (net.Conn, error) {
	ctx := s.ctx
	if tcp, ok := client.RemoteAddr().(*net.TCPAddr); ok {
		// What listens on this machine for this machine only (the cores
		// behind the proxy, the web interface, a database) is not for the
		// other machines the proxy serves. A name is checked once resolved,
		// by the direct dialer, since it may point at this machine too.
		if !tcp.IP.IsLoopback() {
			if ownAddress(address) {
				return nil, outbound.ErrOwnAddress
			}
			ctx = outbound.ForOtherMachine(ctx)
		}
		ctx = process.WithSource(ctx, "tcp", tcp.AddrPort())
	}
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	conn, err := s.dial(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	up := &upstream{Conn: conn, server: s}
	s.track(up, true)
	return up, nil
}

// ownAddress reports whether address ("host:port") names this machine
// itself: localhost, or a loopback, unspecified or own interface address.
func ownAddress(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && outbound.IsOwnAddr(ip)
}

// upstream is an outgoing connection the server closes when it shuts down.
type upstream struct {
	net.Conn
	server *Server
}

func (u *upstream) Close() error {
	u.server.track(u, false)
	return u.Conn.Close()
}

func (u *upstream) CloseWrite() error {
	if cw, ok := u.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// ---------------------------------------------------------------- SOCKS5 --

func (s *Server) serveSOCKS5(c *peekedConn, mustAuth bool) {
	var head [2]byte
	if _, err := io.ReadFull(c, head[:]); err != nil {
		return
	}
	methods := make([]byte, head[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	if mustAuth {
		// Username and password, or nothing.
		if !slices.Contains(methods, 0x02) {
			_, _ = c.Write([]byte{0x05, 0xff})
			return
		}
		if _, err := c.Write([]byte{0x05, 0x02}); err != nil || !s.guard.socksAuth(c, c.from) {
			return
		}
		c.authDone()
	} else if slices.Contains(methods, 0x00) {
		if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
			return
		}
	} else if slices.Contains(methods, 0x02) {
		// A client that only knows how to give a username and password is
		// heard out; nobody is asked for one here.
		if _, err := c.Write([]byte{0x05, 0x02}); err != nil {
			return
		}
		if _, _, ok := readSocksAuth(c); !ok {
			return
		}
		if _, err := c.Write([]byte{0x01, 0x00}); err != nil {
			return
		}
	} else {
		_, _ = c.Write([]byte{0x05, 0xff})
		return
	}

	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil {
		return
	}
	var host string
	switch req[3] {
	case 0x01:
		var raw [4]byte
		if _, err := io.ReadFull(c, raw[:]); err != nil {
			return
		}
		host = netip.AddrFrom4(raw).String()
	case 0x04:
		var raw [16]byte
		if _, err := io.ReadFull(c, raw[:]); err != nil {
			return
		}
		host = netip.AddrFrom16(raw).Unmap().String()
	case 0x03:
		var n [1]byte
		if _, err := io.ReadFull(c, n[:]); err != nil {
			return
		}
		name := make([]byte, n[0])
		if _, err := io.ReadFull(c, name); err != nil {
			return
		}
		host = string(name)
		// It goes into the request to the next proxy as it is.
		if host == "" || strings.ContainsFunc(host, func(r rune) bool { return r <= 0x20 || r == 0x7f }) {
			socksReply(c, 0x01)
			return
		}
	default:
		socksReply(c, 0x08)
		return
	}
	var rawPort [2]byte
	if _, err := io.ReadFull(c, rawPort[:]); err != nil {
		return
	}
	if req[1] != 0x01 {
		// Only CONNECT; BIND and UDP ASSOCIATE are not offered locally.
		socksReply(c, 0x07)
		return
	}
	target := net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(rawPort[:]))))

	up, err := s.outboundDial(c, target)
	if err != nil {
		s.logf("socks5 %s: %v", target, err)
		socksReply(c, 0x05)
		return
	}
	if err := socksReply(c, 0x00); err != nil {
		up.Close()
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	relay.Pipe(c, up)
}

func socksReply(c net.Conn, code byte) error {
	_, err := c.Write([]byte{0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	return err
}

// ------------------------------------------------------------------ HTTP --

// hopHeaders are meaningful only between the client and this proxy.
var hopHeaders = []string{"Proxy-Connection", "Proxy-Authorization", "Proxy-Authenticate"}

func (s *Server) serveHTTP(c *peekedConn, mustAuth bool) {
	var (
		up      net.Conn
		upBuf   *bufio.Reader
		upMeter *metered
		upHost  string
	)
	defer func() {
		if up != nil {
			up.Close()
		}
	}()

	for {
		// The head of a request has an end; whoever sends one without is
		// not waited for, least of all before they have said who they are.
		c.meter.left = maxRequestHead
		req, err := http.ReadRequest(c.r)
		c.meter.left = -1
		if err != nil {
			return
		}
		// Asked once for each connection: what follows on it is the same client.
		if mustAuth {
			if !s.guard.httpAuth(req, c.from) {
				httpAuthRequired(c)
				return
			}
			mustAuth = false
			c.authDone()
		}
		_ = c.SetReadDeadline(time.Time{})

		if req.Method == http.MethodConnect {
			target := withDefaultPort(req.Host, "443")
			tunnel, err := s.outboundDial(c, target)
			if err != nil {
				s.logf("http CONNECT %s: %v", target, err)
				httpError(c, http.StatusBadGateway, err.Error())
				return
			}
			if _, err := io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
				tunnel.Close()
				return
			}
			relay.Pipe(c, tunnel)
			return
		}

		if !req.URL.IsAbs() || req.URL.Host == "" {
			httpError(c, http.StatusBadRequest, "this is a proxy server; send absolute-form requests")
			return
		}
		target := withDefaultPort(req.URL.Host, "80")
		if strings.EqualFold(req.URL.Scheme, "https") {
			target = withDefaultPort(req.URL.Host, "443")
		}
		upgrade := req.Header.Get("Upgrade") != ""
		for _, h := range hopHeaders {
			req.Header.Del(h)
		}
		req.RequestURI = ""
		// A client that asks "may I send the body?" waits for the go-ahead,
		// and the request cannot be passed on before its body is here. So the
		// go-ahead comes from us, and the origin is not asked.
		if strings.Contains(strings.ToLower(req.Header.Get("Expect")), "100-continue") {
			req.Header.Del("Expect")
			if _, err := io.WriteString(c, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
				return
			}
		}

		// A connection to the origin is kept for the next request to the
		// same place. The origin may have closed it in the meantime, which
		// only shows when it is used: a request without a body is then sent
		// again on a new connection. One with a body, or one that changes
		// protocol, does not take that chance.
		// Go would add a User-Agent of its own to a request that has none.
		if _, ok := req.Header["User-Agent"]; !ok {
			req.Header.Set("User-Agent", "")
		}
		// Only what is safe to send twice: the origin may have acted on the
		// first copy before the connection went.
		repeatable := req.Body == http.NoBody && (req.Method == http.MethodGet || req.Method == http.MethodHead ||
			req.Method == http.MethodOptions || req.Method == http.MethodTrace)
		reused := up != nil && upHost == target && repeatable && !upgrade
		if up != nil && !reused {
			up.Close()
			up = nil
		}
		var resp *http.Response
		for {
			if up == nil {
				up, err = s.outboundDial(c, target)
				if err != nil {
					up = nil
					s.logf("http %s: %v", target, err)
					httpError(c, http.StatusBadGateway, err.Error())
					return
				}
				upMeter = &metered{r: up, left: -1, tooLong: errResponseHead}
				upBuf, upHost = bufio.NewReader(upMeter), target
			}
			// Request.Write emits the origin-form request line the server expects.
			err = req.Write(up)
			forwarded := false
			if err == nil {
				// The head of the answer has an end too, and comes in time:
				// an origin that sends one without is not buffered until
				// memory runs out.
				upMeter.left = maxResponseHead
				_ = up.SetReadDeadline(time.Now().Add(responseHeadTimeout))
				resp, forwarded, err = readResponse(upBuf, req, c)
				upMeter.left = -1
				_ = up.SetReadDeadline(time.Time{})
			}
			if err == nil {
				break
			}
			if reused && !forwarded {
				reused = false
				up.Close()
				up = nil
				continue
			}
			if !forwarded {
				httpError(c, http.StatusBadGateway, err.Error())
			}
			return
		}
		if resp.StatusCode == http.StatusSwitchingProtocols {
			// WebSocket and friends: the origin agreed, and from here on the
			// stream is opaque. (An origin that declines answers normally,
			// and the connection goes on carrying HTTP requests.)
			err = resp.Write(c)
			resp.Body.Close()
			if err != nil {
				return
			}
			relay.Pipe(c, &peekedConn{Conn: up, r: upBuf})
			up = nil
			return
		}
		if !req.ProtoAtLeast(1, 1) {
			// It cannot take a body in chunks: the end of the connection
			// is the end of the body.
			resp.Proto, resp.ProtoMajor, resp.ProtoMinor = "HTTP/1.0", 1, 0
			if len(resp.TransferEncoding) > 0 {
				resp.TransferEncoding = nil
				resp.ContentLength = -1
			}
			resp.Close = true
		}
		closeAfter := resp.Close || req.Close
		err = resp.Write(c)
		resp.Body.Close()
		if err != nil || closeAfter {
			return
		}
		_ = c.SetReadDeadline(time.Now().Add(90 * time.Second)) // keep-alive idle
	}
}

// readResponse reads the response to req, passing interim ones (100
// Continue, 103 Early Hints) on to the client on the way. forwarded reports
// that the client has already been sent something.
func readResponse(r *bufio.Reader, req *http.Request, client io.Writer) (resp *http.Response, forwarded bool, err error) {
	for {
		resp, err = http.ReadResponse(r, req)
		if err != nil {
			return nil, forwarded, err
		}
		if resp.StatusCode < 100 || resp.StatusCode > 199 || resp.StatusCode == http.StatusSwitchingProtocols {
			return resp, forwarded, nil
		}
		forwarded = true
		err = resp.Write(client)
		resp.Body.Close()
		if err != nil {
			return nil, forwarded, err
		}
	}
}

func httpError(w io.Writer, code int, msg string) {
	body := msg + "\n"
	fmt.Fprintf(w, "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		code, http.StatusText(code), len(body), body)
}

func withDefaultPort(hostport, port string) string {
	if _, _, err := net.SplitHostPort(hostport); err == nil {
		return hostport
	}
	return net.JoinHostPort(strings.Trim(hostport, "[]"), port)
}

// maxRequestHead is how long the head of an HTTP request may be.
const maxRequestHead = 64 << 10

// maxResponseHead is how much may be read from the origin before the head of
// its answer is complete (interim answers included), and responseHeadTimeout
// how long it may take. The limit counts what the buffer reads ahead of the
// head too, so it leaves room for that. The time is long: a long poll is an
// answer whose head comes when there is news, and cutting it would be a
// dropped connection; an origin that is gone is found by TCP keepalive.
const (
	maxResponseHead     = 128 << 10
	responseHeadTimeout = 30 * time.Minute
)

var (
	errRequestHead  = errors.New("the request head is too long")
	errResponseHead = errors.New("the response head of the origin server is too long")
)

// metered reads from one side and, while left is not negative, stops after
// that many bytes with tooLong (errRequestHead when nil).
type metered struct {
	r       io.Reader
	left    int
	tooLong error
}

func (m *metered) Read(p []byte) (int, error) {
	if m.left < 0 {
		return m.r.Read(p)
	}
	if m.left == 0 {
		if m.tooLong != nil {
			return 0, m.tooLong
		}
		return 0, errRequestHead
	}
	if len(p) > m.left {
		p = p[:m.left]
	}
	n, err := m.r.Read(p)
	m.left -= n
	return n, err
}

// peekedConn reads through the bufio.Reader that already consumed the
// beginning of the stream.
type peekedConn struct {
	net.Conn
	r     *bufio.Reader
	meter *metered // nil for the outgoing side
	// For a client that is to give a username and password: where it comes
	// from, and what to call once it has.
	from     netip.Addr
	authDone func()
}

func (c *peekedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func (c *peekedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
