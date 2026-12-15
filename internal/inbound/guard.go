package inbound

import (
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// Guard decides who may use a listener that is reachable from other
// machines. Without a Guard everybody may, which is right for a listener
// bound to 127.0.0.1.
type Guard struct {
	// LAN admits machines of the local network (private and link-local
	// addresses), without asking who they are. This machine itself is
	// admitted that way with or without it, unless Everyone is set.
	LAN bool
	// WAN admits everybody else too, and whoever LAN does not admit, once
	// they have given a username and password that Check accepts: by SOCKS5
	// username/password authentication, or HTTP proxy authentication.
	WAN   bool
	Check func(username, password string) bool
	// Everyone asks this machine for the username and password too: the
	// rule of a port that is there for the internet.
	Everyone bool

	// limit slows down guessing the password (see limit.go).
	limit limiter
}

type access int

const (
	refused access = iota
	open
	authenticated // admitted after a username and password
)

// cgnat is the shared address space of carrier-grade NAT (RFC 6598): not the
// local network, although not the internet proper either.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

func local(a netip.Addr) bool {
	return a.IsPrivate() || a.IsLinkLocalUnicast()
}

func (g *Guard) access(remote net.Addr) access {
	if g == nil {
		return open
	}
	tcp, ok := remote.(*net.TCPAddr)
	if !ok {
		return refused
	}
	a := tcp.AddrPort().Addr().Unmap()
	switch {
	case a.IsLoopback() && !g.Everyone:
		return open
	case g.LAN && local(a) && !cgnat.Contains(a):
		return open
	case g.WAN && g.Check != nil:
		if g.limit.blocked(a) {
			return refused
		}
		return authenticated
	}
	return refused
}

// check asks Check, and keeps the record that slows down guessing: a
// wrong answer is given late, and counts against from.
func (g *Guard) check(from netip.Addr, username, password string) bool {
	if g.Check(username, password) {
		g.limit.succeeded(from)
		return true
	}
	g.limit.failed(from)
	return false
}

// socksAuth is the username/password sub-negotiation of RFC 1929.
func (g *Guard) socksAuth(c net.Conn, from netip.Addr) bool {
	username, password, ok := readSocksAuth(c)
	if !ok {
		return false
	}
	if !g.check(from, username, password) {
		_, _ = c.Write([]byte{0x01, 0x01})
		return false
	}
	_, err := c.Write([]byte{0x01, 0x00})
	return err == nil
}

// httpAuth checks the Proxy-Authorization of a request. A request without
// one is not a wrong guess: clients send one only once they are asked.
func (g *Guard) httpAuth(req *http.Request, from netip.Addr) bool {
	scheme, encoded, ok := strings.Cut(req.Header.Get("Proxy-Authorization"), " ")
	if !ok {
		return false
	}
	username, password := "", ""
	if strings.EqualFold(scheme, "Basic") {
		if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded)); err == nil {
			username, password, _ = strings.Cut(string(raw), ":")
		}
	}
	return g.check(from, username, password)
}

func httpAuthRequired(w io.Writer) {
	const body = "proxy authentication required\n"
	_, _ = io.WriteString(w, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Netro\"\r\n"+
		"Content-Type: text/plain; charset=utf-8\r\nContent-Length: 30\r\nConnection: close\r\n\r\n"+body)
}

// readSocksAuth reads the username and password a SOCKS5 client sends.
func readSocksAuth(c io.Reader) (username, password string, ok bool) {
	var head [2]byte
	if _, err := io.ReadFull(c, head[:]); err != nil || head[0] != 0x01 {
		return "", "", false
	}
	name := make([]byte, head[1])
	if _, err := io.ReadFull(c, name); err != nil {
		return "", "", false
	}
	var n [1]byte
	if _, err := io.ReadFull(c, n[:]); err != nil {
		return "", "", false
	}
	pass := make([]byte, n[0])
	if _, err := io.ReadFull(c, pass); err != nil {
		return "", "", false
	}
	return string(name), string(pass), true
}
