package outbound

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"
)

// SOCKS5 is an RFC 1928 client with optional RFC 1929 username/password
// authentication. It supports CONNECT and UDP ASSOCIATE.
type SOCKS5 struct {
	Server
}

const (
	socksVersion     = 0x05
	socksCmdConnect  = 0x01
	socksCmdUDP      = 0x03
	socksAtypIPv4    = 0x01
	socksAtypDomain  = 0x03
	socksAtypIPv6    = 0x04
	socksAuthNone    = 0x00
	socksAuthUserPwd = 0x02
	socksAuthNoMatch = 0xff
)

var socksReplies = map[byte]string{
	0x01: "general SOCKS server failure",
	0x02: "connection not allowed by ruleset",
	0x03: "network unreachable",
	0x04: "host unreachable",
	0x05: "connection refused",
	0x06: "TTL expired",
	0x07: "command not supported",
	0x08: "address type not supported",
}

func (s *SOCKS5) SupportsUDP() bool { return true }

func (s *SOCKS5) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := s.dial(ctx, "tcp", s.Address)
	if err != nil {
		return nil, fmt.Errorf("connect to socks5 server: %w", err)
	}
	done := withDeadline(ctx, conn)
	_, err = s.handshake(conn, socksCmdConnect, address)
	done()
	if err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// handshake negotiates authentication, sends one request and returns the
// address the server bound for it.
func (s *SOCKS5) handshake(conn net.Conn, cmd byte, address string) (bound socksAddr, err error) {
	methods := []byte{socksAuthNone}
	if s.Username != "" {
		methods = []byte{socksAuthNone, socksAuthUserPwd}
	}
	if _, err = conn.Write(append([]byte{socksVersion, byte(len(methods))}, methods...)); err != nil {
		return bound, err
	}
	var choice [2]byte
	if _, err = io.ReadFull(conn, choice[:]); err != nil {
		return bound, fmt.Errorf("socks5 greeting: %w", err)
	}
	if choice[0] != socksVersion {
		return bound, fmt.Errorf("socks5: unexpected server version %d (is this really a SOCKS5 proxy?)", choice[0])
	}
	switch choice[1] {
	case socksAuthNone:
	case socksAuthUserPwd:
		if len(s.Username) > 255 || len(s.Password) > 255 {
			return bound, errors.New("socks5: username or password is too long")
		}
		req := []byte{0x01, byte(len(s.Username))}
		req = append(req, s.Username...)
		req = append(req, byte(len(s.Password)))
		req = append(req, s.Password...)
		if _, err = conn.Write(req); err != nil {
			return bound, err
		}
		var status [2]byte
		if _, err = io.ReadFull(conn, status[:]); err != nil {
			return bound, fmt.Errorf("socks5 auth: %w", err)
		}
		if status[1] != 0x00 {
			return bound, errors.New("socks5: authentication failed (wrong username or password)")
		}
	case socksAuthNoMatch:
		return bound, errors.New("socks5: server requires authentication")
	default:
		return bound, fmt.Errorf("socks5: unsupported auth method %#x", choice[1])
	}

	host, port, err := splitHostPort(address)
	if err != nil {
		return bound, err
	}
	req := []byte{socksVersion, cmd, 0x00}
	req, err = appendSocksAddr(req, host, port)
	if err != nil {
		return bound, err
	}
	if _, err = conn.Write(req); err != nil {
		return bound, err
	}

	var head [3]byte
	if _, err = io.ReadFull(conn, head[:]); err != nil {
		return bound, fmt.Errorf("socks5 reply: %w", err)
	}
	if head[1] != 0x00 {
		msg, ok := socksReplies[head[1]]
		if !ok {
			msg = fmt.Sprintf("unknown error %#x", head[1])
		}
		return bound, fmt.Errorf("socks5: %s", msg)
	}
	return readSocksAddr(conn)
}

// socksAddr is an address as it appears on the wire.
type socksAddr struct {
	IP     netip.Addr // valid unless Domain is set
	Domain string
	Port   uint16
}

func appendSocksAddr(b []byte, host string, port uint16) ([]byte, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			b = append(b, socksAtypIPv4)
		} else {
			b = append(b, socksAtypIPv6)
		}
		b = append(b, ip.AsSlice()...)
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, fmt.Errorf("socks5: invalid host %q", host)
		}
		b = append(b, socksAtypDomain, byte(len(host)))
		b = append(b, host...)
	}
	return binary.BigEndian.AppendUint16(b, port), nil
}

func readSocksAddr(r io.Reader) (a socksAddr, err error) {
	var atyp [1]byte
	if _, err = io.ReadFull(r, atyp[:]); err != nil {
		return a, err
	}
	switch atyp[0] {
	case socksAtypIPv4:
		var raw [4]byte
		if _, err = io.ReadFull(r, raw[:]); err != nil {
			return a, err
		}
		a.IP = netip.AddrFrom4(raw)
	case socksAtypIPv6:
		var raw [16]byte
		if _, err = io.ReadFull(r, raw[:]); err != nil {
			return a, err
		}
		a.IP = netip.AddrFrom16(raw).Unmap()
	case socksAtypDomain:
		var n [1]byte
		if _, err = io.ReadFull(r, n[:]); err != nil {
			return a, err
		}
		name := make([]byte, n[0])
		if _, err = io.ReadFull(r, name); err != nil {
			return a, err
		}
		a.Domain = string(name)
	default:
		return a, fmt.Errorf("socks5: unknown address type %#x", atyp[0])
	}
	var port [2]byte
	if _, err = io.ReadFull(r, port[:]); err != nil {
		return a, err
	}
	a.Port = binary.BigEndian.Uint16(port[:])
	return a, nil
}

// ListenPacket performs UDP ASSOCIATE. The association lives as long as the
// TCP control connection, so both are owned by the returned PacketConn.
func (s *SOCKS5) ListenPacket(ctx context.Context) (PacketConn, error) {
	ctrl, err := s.dial(ctx, "tcp", s.Address)
	if err != nil {
		return nil, fmt.Errorf("connect to socks5 server: %w", err)
	}
	done := withDeadline(ctx, ctrl)
	bound, err := s.handshake(ctrl, socksCmdUDP, "0.0.0.0:0")
	done()
	if err != nil {
		ctrl.Close()
		return nil, err
	}

	// Many servers answer with 0.0.0.0 (or a private address behind NAT);
	// in both cases the relay is reachable on the server's own IP.
	relayIP := bound.IP
	serverIP := netip.Addr{}
	if tcp, ok := ctrl.RemoteAddr().(*net.TCPAddr); ok {
		serverIP = tcp.AddrPort().Addr().Unmap()
	}
	behindNAT := (relayIP.IsPrivate() || relayIP.IsLoopback() || relayIP.IsLinkLocalUnicast()) &&
		serverIP.IsValid() && !serverIP.IsPrivate() && !serverIP.IsLoopback() && !serverIP.IsLinkLocalUnicast()
	if bound.Domain != "" || !relayIP.IsValid() || relayIP.IsUnspecified() || behindNAT {
		relayIP = serverIP
	}
	if !relayIP.IsValid() {
		ctrl.Close()
		return nil, errors.New("socks5: server returned no usable UDP relay address")
	}
	relay := netip.AddrPortFrom(relayIP, bound.Port)

	udp, err := s.dial(ctx, "udp", relay.String())
	if err != nil {
		ctrl.Close()
		return nil, fmt.Errorf("open udp relay socket: %w", err)
	}
	pc := &socksPacketConn{ctrl: ctrl, udp: udp}
	go func() {
		// The server closes the control connection to end the association.
		_, _ = io.Copy(io.Discard, ctrl)
		pc.Close()
	}()
	return pc, nil
}

type socksPacketConn struct {
	ctrl net.Conn
	udp  net.Conn
	once sync.Once
	rbuf [65535]byte
}

func (c *socksPacketConn) ReadFrom(p []byte) (int, netip.AddrPort, error) {
	for {
		n, err := c.udp.Read(c.rbuf[:])
		if err != nil {
			return 0, netip.AddrPort{}, err
		}
		// RSV(2) FRAG(1) ATYP(1) ADDR PORT DATA; fragments are not supported.
		if n < 4 || c.rbuf[2] != 0x00 {
			continue
		}
		var hdr int
		var ip netip.Addr
		switch c.rbuf[3] {
		case socksAtypIPv4:
			hdr = 4 + 4 + 2
			if n < hdr {
				continue
			}
			ip = netip.AddrFrom4([4]byte(c.rbuf[4:8]))
		case socksAtypIPv6:
			hdr = 4 + 16 + 2
			if n < hdr {
				continue
			}
			ip = netip.AddrFrom16([16]byte(c.rbuf[4:20])).Unmap()
		default:
			continue
		}
		port := binary.BigEndian.Uint16(c.rbuf[hdr-2 : hdr])
		return copy(p, c.rbuf[hdr:n]), netip.AddrPortFrom(ip, port), nil
	}
}

func (c *socksPacketConn) WriteTo(p []byte, to netip.AddrPort) (int, error) {
	buf := make([]byte, 0, 22+len(p))
	buf = append(buf, 0x00, 0x00, 0x00)
	buf, err := appendSocksAddr(buf, to.Addr().String(), to.Port())
	if err != nil {
		return 0, err
	}
	buf = append(buf, p...)
	if _, err := c.udp.Write(buf); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *socksPacketConn) SetReadDeadline(t time.Time) error { return c.udp.SetReadDeadline(t) }

func (c *socksPacketConn) Close() error {
	c.once.Do(func() {
		c.udp.Close()
		c.ctrl.Close()
	})
	return nil
}
