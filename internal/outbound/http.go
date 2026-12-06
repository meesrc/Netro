package outbound

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"strings"
)

// HTTP tunnels TCP streams through an HTTP proxy using the CONNECT method,
// with optional Basic authentication. HTTP proxies cannot carry UDP.
type HTTP struct {
	Server
}

func (h *HTTP) SupportsUDP() bool { return false }

func (h *HTTP) ListenPacket(context.Context) (PacketConn, error) { return nil, ErrUDPUnsupported }

func (h *HTTP) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := h.dial(ctx, "tcp", h.Address)
	if err != nil {
		return nil, fmt.Errorf("connect to http proxy: %w", err)
	}
	done := withDeadline(ctx, conn)
	out, err := h.connect(conn, address)
	done()
	if err != nil {
		conn.Close()
		return nil, err
	}
	return out, nil
}

func (h *HTTP) connect(conn net.Conn, address string) (net.Conn, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", address, address)
	b.WriteString("User-Agent: Netro\r\nProxy-Connection: Keep-Alive\r\n")
	if h.Username != "" {
		token := base64.StdEncoding.EncodeToString([]byte(h.Username + ":" + h.Password))
		b.WriteString("Proxy-Authorization: Basic " + token + "\r\n")
	}
	b.WriteString("\r\n")
	if _, err := conn.Write([]byte(b.String())); err != nil {
		return nil, err
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return nil, fmt.Errorf("http proxy reply: %w (is this really an HTTP proxy?)", err)
	}
	resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusProxyAuthRequired:
		return nil, fmt.Errorf("http proxy: authentication failed (407)")
	case resp.StatusCode < 200 || resp.StatusCode > 299:
		return nil, fmt.Errorf("http proxy refused CONNECT to %s: %s", address, resp.Status)
	}
	if br.Buffered() == 0 {
		return conn, nil
	}
	// The server already sent tunnel payload along with its reply.
	return &bufferedConn{Conn: conn, r: br}, nil
}

// bufferedConn replays bytes that were read ahead during the handshake.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// CloseWrite keeps half-close working through the wrapper.
func (c *bufferedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
