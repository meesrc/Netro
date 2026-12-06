package sniff

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"testing"

	"netro/internal/sniff/quictest"
)

// The keys of RFC 9001 appendix A.1, derived from the connection ID used
// there.
func TestQUICInitialKeys(t *testing.T) {
	dcid, _ := hex.DecodeString("8394c8f03e515708")
	v1 := quicVersions[1]
	initial, err := hkdf.Extract(sha256.New, dcid, v1.salt)
	if err != nil {
		t.Fatal(err)
	}
	secret := expandLabel(initial, "client in", 32)
	for _, c := range []struct {
		label  string
		length int
		want   string
	}{
		{v1.keyLabel, 16, "1f369613dd76d5467730efcbe3b1a22d"},
		{v1.ivLabel, 12, "fa044b2f42a3fd3b46fb255c"},
		{v1.hpLbl, 16, "9f50449e04a0e810283a1e9933adedd2"},
	} {
		if got := hex.EncodeToString(expandLabel(secret, c.label, c.length)); got != c.want {
			t.Errorf("%s = %s, want %s", c.label, got, c.want)
		}
	}
}

func TestQUICServerName(t *testing.T) {
	flight := quictest.ClientFlight(t, "quic.example.com")
	sizes := []int{}
	for _, d := range flight {
		sizes = append(sizes, len(d))
	}
	t.Logf("the client's first flight: %d datagrams %v", len(flight), sizes)
	original := make([][]byte, len(flight))
	for i, d := range flight {
		original[i] = bytes.Clone(d)
	}

	feed := func(datagrams [][]byte) (string, bool) {
		var q QUIC
		for _, d := range datagrams {
			if name, done := q.Add(d); done {
				return name, true
			}
		}
		return "", false
	}

	if name, done := feed(flight); !done || name != "quic.example.com" {
		t.Fatalf("in order: name %q, done %v", name, done)
	}
	// Datagrams may overtake each other.
	reversed := slices.Clone(flight)
	slices.Reverse(reversed)
	if name, done := feed(reversed); !done || name != "quic.example.com" {
		t.Fatalf("reversed: name %q, done %v", name, done)
	}
	// A duplicate (retransmission) changes nothing.
	if name, done := feed(append([][]byte{flight[0]}, flight...)); !done || name != "quic.example.com" {
		t.Fatalf("with a duplicate: name %q, done %v", name, done)
	}
	if len(flight) > 1 {
		// Part of the hello is either enough or asks for more; it is never
		// mistaken for a hello without a name.
		for i, d := range flight {
			if name, done := feed([][]byte{d}); done && name != "quic.example.com" {
				t.Errorf("datagram %d alone: gave up (name %q)", i, name)
			}
		}
	}
	// The datagrams are forwarded afterwards and must be untouched.
	for i := range flight {
		if !bytes.Equal(flight[i], original[i]) {
			t.Fatalf("datagram %d was modified", i)
		}
	}
}

func TestQUICRejectsOtherTraffic(t *testing.T) {
	flight := quictest.ClientFlight(t, "quic.example.com")
	damaged := bytes.Clone(flight[0])
	damaged[len(damaged)/2] ^= 0xff // fails authentication
	truncated := flight[0][:40]
	unknownVersion := bytes.Clone(flight[0])
	copy(unknownVersion[1:5], []byte{0xfa, 0xce, 0xb0, 0x0c})

	for name, datagram := range map[string][]byte{
		"empty":           nil,
		"dns":             {0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
		"short header":    append([]byte{0x40}, make([]byte, 60)...),
		"damaged":         damaged,
		"truncated":       truncated,
		"unknown version": unknownVersion,
		"random":          bytes.Repeat([]byte{0xc3}, 1200),
	} {
		var q QUIC
		if got, done := q.Add(datagram); got != "" || !done {
			t.Errorf("%s: name %q, done %v; want no name and done", name, got, done)
		}
	}
}
