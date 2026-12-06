// Package sniff recovers the host name a connection is meant for from the
// first bytes the client sends: the server_name extension of a TLS
// ClientHello, or the Host header of a plain HTTP request.
//
// TUN mode only sees IP addresses. Looking at the opening bytes is what lets
// domain rules apply there even when the address was not resolved through
// our own DNS (an app with built-in DoH, a cached or hard-coded address).
// Nothing is decrypted: the server name travels in clear text.
package sniff

import (
	"bytes"
	"net"
	"net/netip"
	"strings"
	"time"
)

type state int

const (
	noMatch  state = iota // the data is not this protocol, or carries no name
	needMore              // could still be: read more
	found
)

const (
	maxTLSRecord = 16384
	maxPeek      = 5 + maxTLSRecord
	maxHTTPHead  = 8192
)

// Peek reads the client's opening bytes from conn, for at most timeout, and
// returns the host name found in them ("" if none) together with a
// connection that yields those bytes again, so the caller can forward the
// stream unchanged. Clients of protocols where the server speaks first send
// nothing, so for them the call lasts the whole timeout.
func Peek(conn net.Conn, timeout time.Duration) (net.Conn, string) {
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	defer conn.SetReadDeadline(time.Time{})

	var buf []byte
	chunk := make([]byte, 4096)
	name := ""
	for len(buf) < maxPeek {
		n, err := conn.Read(chunk)
		buf = append(buf, chunk[:n]...)
		var st state
		name, st = inspect(buf)
		if st != needMore || err != nil {
			break
		}
	}
	if len(buf) == 0 {
		return conn, ""
	}
	return &prefixConn{Conn: conn, prefix: buf}, name
}

func inspect(b []byte) (string, state) {
	name, tlsState := tlsServerName(b)
	if tlsState == found {
		return clean(name)
	}
	name, httpState := httpHost(b)
	if httpState == found {
		return clean(name)
	}
	if tlsState == needMore || httpState == needMore {
		return "", needMore
	}
	return "", noMatch
}

// clean normalises a sniffed name and rejects what is not a host name (an IP
// literal says nothing the destination address does not).
func clean(name string) (string, state) {
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	if name == "" || len(name) > 253 || !strings.Contains(name, ".") {
		return "", noMatch
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return "", noMatch
	}
	for _, c := range []byte(name) {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_') {
			return "", noMatch
		}
	}
	return name, found
}

// cursor reads big-endian fields and remembers running out of data.
type cursor struct {
	b     []byte
	short bool
}

func (c *cursor) take(n int) []byte {
	if c.short || n < 0 || len(c.b) < n {
		c.short = true
		return nil
	}
	out := c.b[:n]
	c.b = c.b[n:]
	return out
}

func (c *cursor) u8() int {
	if b := c.take(1); b != nil {
		return int(b[0])
	}
	return 0
}

func (c *cursor) u16() int {
	if b := c.take(2); b != nil {
		return int(b[0])<<8 | int(b[1])
	}
	return 0
}

// tlsServerName extracts the SNI from a TLS ClientHello. The hello may
// arrive in several TCP segments (post-quantum key shares made it larger
// than one packet), hence needMore.
func tlsServerName(b []byte) (string, state) {
	// Record header: type 22 (handshake), version 3.x, length.
	if len(b) >= 1 && b[0] != 0x16 || len(b) >= 2 && b[1] != 0x03 {
		return "", noMatch
	}
	if len(b) < 5 {
		return "", needMore
	}
	recordLen := int(b[3])<<8 | int(b[4])
	if recordLen == 0 || recordLen > maxTLSRecord {
		return "", noMatch
	}
	body := b[5:]
	complete := len(body) >= recordLen
	if complete {
		body = body[:recordLen]
	}
	return helloServerName(body, complete)
}

// helloServerName finds the server name in a ClientHello handshake message
// (starting at its type byte). complete says that body is all of it.
func helloServerName(body []byte, complete bool) (string, state) {
	// When the data runs out, the answer depends on whether more is coming.
	incomplete := func() (string, state) {
		if complete {
			return "", noMatch
		}
		return "", needMore
	}

	c := &cursor{b: body}
	if c.u8() != 0x01 && !c.short { // handshake type: ClientHello
		return "", noMatch
	}
	c.take(3)       // handshake length
	c.take(2 + 32)  // client version, random
	c.take(c.u8())  // session id
	c.take(c.u16()) // cipher suites
	c.take(c.u8())  // compression methods
	c.u16()         // extensions length
	if c.short {
		return incomplete()
	}
	for len(c.b) > 0 {
		extType := c.u16()
		ext := c.take(c.u16())
		if c.short {
			return incomplete()
		}
		if extType != 0 { // server_name
			continue
		}
		e := &cursor{b: ext}
		e.u16() // list length
		for len(e.b) > 0 {
			nameType := e.u8()
			name := e.take(e.u16())
			if e.short {
				return "", noMatch
			}
			if nameType == 0 { // host_name
				return string(name), found
			}
		}
		return "", noMatch
	}
	return incomplete() // a hello without SNI, or more extensions to come
}

var httpMethods = [][]byte{
	[]byte("GET "), []byte("POST "), []byte("HEAD "), []byte("PUT "), []byte("DELETE "),
	[]byte("OPTIONS "), []byte("PATCH "), []byte("CONNECT "), []byte("TRACE "),
}

// httpHost extracts the Host header of a plain HTTP/1.x request.
func httpHost(b []byte) (string, state) {
	isRequest, couldBe := false, false
	for _, m := range httpMethods {
		if bytes.HasPrefix(b, m) {
			isRequest = true
			break
		}
		if len(b) < len(m) && bytes.HasPrefix(m, b) {
			couldBe = true
		}
	}
	if !isRequest {
		if couldBe {
			return "", needMore
		}
		return "", noMatch
	}
	head := b
	end := bytes.Index(b, []byte("\r\n\r\n"))
	if end >= 0 {
		head = b[:end+2]
	}
	// Only complete lines are considered, so a header cut off by the read
	// boundary is not mistaken for a short host name.
	for rest := head; ; {
		i := bytes.Index(rest, []byte("\r\n"))
		if i < 0 {
			break
		}
		line := rest[:i]
		rest = rest[i+2:]
		if len(line) > 5 && strings.EqualFold(string(line[:5]), "host:") {
			host := strings.TrimSpace(string(line[5:]))
			if h, _, err := net.SplitHostPort(host); err == nil {
				host = h
			}
			return host, found
		}
	}
	if end >= 0 || len(b) >= maxHTTPHead {
		return "", noMatch
	}
	return "", needMore
}

// prefixConn replays the peeked bytes before reading from the connection.
type prefixConn struct {
	net.Conn
	prefix []byte
}

func (c *prefixConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

// CloseWrite keeps half-close working through the wrapper.
func (c *prefixConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
