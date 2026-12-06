package sniff

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
)

// QUIC (HTTP/3) carries its TLS ClientHello inside Initial packets. They are
// encrypted, but only against tampering: the keys derive from a constant
// published in the RFC and the connection ID in the packet itself (RFC 9001
// section 5.2), so anyone on the path can read the server name.

type quicVersion struct {
	salt                     []byte
	keyLabel, ivLabel, hpLbl string
	initialType              byte // value of the two packet type bits
}

var quicVersions = map[uint32]quicVersion{
	0x00000001: { // RFC 9000
		salt:     []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a},
		keyLabel: "quic key", ivLabel: "quic iv", hpLbl: "quic hp", initialType: 0,
	},
	0x6b3343cf: { // RFC 9369 (version 2)
		salt:     []byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9},
		keyLabel: "quicv2 key", ivLabel: "quicv2 iv", hpLbl: "quicv2 hp", initialType: 1,
	},
}

const (
	maxQUICCrypto = 16384 // a ClientHello larger than this is not looked at
	gcmTagSize    = 16
)

// QUIC collects the ClientHello of one QUIC connection from the client's
// first datagrams. The hello often spans two Initial packets (post-quantum
// key shares), and some clients send its pieces out of order. The zero value
// is ready to use.
type QUIC struct {
	data     []byte // CRYPTO stream contents, by offset
	have     []bool // which bytes of data have arrived
	initials int    // Initial packets decrypted so far
}

// Add feeds the next datagram the client sent; it is not modified. It
// returns the server name once known. done reports that there is nothing to
// be gained from further datagrams: the name was found, or this is not QUIC,
// or the hello carries no usable name.
func (q *QUIC) Add(datagram []byte) (name string, done bool) {
	// A datagram may hold several coalesced packets.
	for rest := datagram; len(rest) > 0; {
		payload, next, ok := openInitial(rest)
		if !ok {
			break
		}
		q.initials++
		if !q.frames(payload) {
			return "", true
		}
		rest = next
	}
	if q.initials == 0 {
		return "", true // not QUIC, or a version we cannot read
	}

	// The part of the handshake stream that is there without gaps.
	n := 0
	for n < len(q.have) && q.have[n] {
		n++
	}
	if n < 4 {
		return "", false
	}
	if q.data[0] != 0x01 { // not a ClientHello
		return "", true
	}
	total := 4 + int(q.data[1])<<16 + int(q.data[2])<<8 + int(q.data[3])
	if total > maxQUICCrypto {
		return "", true
	}
	raw, st := helloServerName(q.data[:min(n, total)], n >= total)
	switch st {
	case needMore:
		return "", false
	case found:
		name, _ = clean(raw)
		return name, true
	default:
		return "", true
	}
}

// frames stores the CRYPTO frames of a decrypted Initial payload. It reports
// false when the payload is not what a client's first flight looks like.
func (q *QUIC) frames(p []byte) bool {
	c := &cursor{b: p}
	for len(c.b) > 0 {
		switch typ := c.varint(); typ {
		case 0x00, 0x01: // PADDING, PING
		case 0x02, 0x03: // ACK
			c.varint() // largest acknowledged
			c.varint() // delay
			ranges := c.varint()
			c.varint() // first range
			for i := uint64(0); i < ranges && !c.short; i++ {
				c.varint()
				c.varint()
			}
			if typ == 0x03 { // ECN counts
				c.varint()
				c.varint()
				c.varint()
			}
		case 0x06: // CRYPTO
			offset, length := c.varint(), c.varint()
			if c.short || offset > maxQUICCrypto || length > maxQUICCrypto || offset+length > maxQUICCrypto {
				return false
			}
			data := c.take(int(length))
			if c.short {
				return false
			}
			end := int(offset) + len(data)
			if end > len(q.data) {
				q.data = append(q.data, make([]byte, end-len(q.data))...)
				q.have = append(q.have, make([]bool, end-len(q.have))...)
			}
			copy(q.data[offset:], data)
			for i := int(offset); i < end; i++ {
				q.have[i] = true
			}
		default: // CONNECTION_CLOSE, or something that does not belong here
			return true
		}
		if c.short {
			return false
		}
	}
	return true
}

// varint reads a QUIC variable-length integer (RFC 9000 section 16).
func (c *cursor) varint() uint64 {
	if len(c.b) == 0 {
		c.short = true
		return 0
	}
	b := c.take(1 << (c.b[0] >> 6))
	if b == nil {
		return 0
	}
	v := uint64(b[0] & 0x3f)
	for _, x := range b[1:] {
		v = v<<8 | uint64(x)
	}
	return v
}

// openInitial decrypts the client Initial packet at the start of b. It
// returns the frames, and whatever follows the packet in the datagram.
func openInitial(b []byte) (payload, next []byte, ok bool) {
	// Long header with the fixed bit set, then the version.
	if len(b) < 7 || b[0]&0xc0 != 0xc0 {
		return nil, nil, false
	}
	version, known := quicVersions[binary.BigEndian.Uint32(b[1:5])]
	if !known || b[0]>>4&3 != version.initialType {
		return nil, nil, false
	}
	c := &cursor{b: b[5:]}
	dcid := c.take(c.u8())
	c.take(c.u8())            // source connection id
	c.take(int(c.varint()))   // token
	length := int(c.varint()) // packet number + payload
	if c.short || len(dcid) > 20 {
		return nil, nil, false
	}
	pnOffset := len(b) - len(c.b)
	if length < 4+gcmTagSize || length > len(c.b) {
		return nil, nil, false
	}
	next = b[pnOffset+length:]

	// Keys of the client's Initial packets (RFC 9001 section 5.2).
	initial, err := hkdf.Extract(sha256.New, dcid, version.salt)
	if err != nil {
		return nil, nil, false
	}
	secret := expandLabel(initial, "client in", 32)
	key := expandLabel(secret, version.keyLabel, 16)
	iv := expandLabel(secret, version.ivLabel, 12)
	hp := expandLabel(secret, version.hpLbl, 16)

	// Remove header protection (section 5.4): it hides the packet number
	// and its length. Work on a copy; the datagram is forwarded as it came.
	hpBlock, err := aes.NewCipher(hp)
	if err != nil {
		return nil, nil, false
	}
	var mask [aes.BlockSize]byte
	hpBlock.Encrypt(mask[:], b[pnOffset+4:pnOffset+4+aes.BlockSize])
	header := append([]byte(nil), b[:pnOffset+4]...)
	header[0] ^= mask[0] & 0x0f
	pnLen := int(header[0]&3) + 1
	header = header[:pnOffset+pnLen]
	for i := 0; i < pnLen; i++ {
		header[pnOffset+i] ^= mask[1+i]
		iv[len(iv)-pnLen+i] ^= header[pnOffset+i]
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, false
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, false
	}
	payload, err = aead.Open(nil, iv, b[pnOffset+pnLen:pnOffset+length], header)
	if err != nil {
		return nil, nil, false
	}
	return payload, next, true
}

// expandLabel is HKDF-Expand-Label of TLS 1.3 (RFC 8446 section 7.1) with an
// empty context.
func expandLabel(secret []byte, label string, length int) []byte {
	full := "tls13 " + label
	info := make([]byte, 0, 4+len(full))
	info = append(info, byte(length>>8), byte(length), byte(len(full)))
	info = append(info, full...)
	info = append(info, 0)
	out, err := hkdf.Expand(sha256.New, secret, string(info), length)
	if err != nil {
		return make([]byte, length)
	}
	return out
}
