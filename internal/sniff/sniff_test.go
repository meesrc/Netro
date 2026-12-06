package sniff

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"
)

// clientHello captures what a real TLS client (Go's, including its
// post-quantum key share, which makes the hello span more than one packet)
// sends first.
func clientHello(t *testing.T, serverName string) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer server.Close()
	go func() {
		c := tls.Client(client, &tls.Config{ServerName: serverName, InsecureSkipVerify: serverName == ""})
		_ = c.Handshake() // fails once we close; only the first flight matters
		client.Close()
	}()
	_ = server.SetReadDeadline(time.Now().Add(5 * time.Second))
	header := make([]byte, 5)
	if _, err := io.ReadFull(server, header); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, int(header[3])<<8|int(header[4]))
	if _, err := io.ReadFull(server, body); err != nil {
		t.Fatal(err)
	}
	return append(header, body...)
}

func TestTLSServerName(t *testing.T) {
	hello := clientHello(t, "www.example.com")
	t.Logf("ClientHello is %d bytes", len(hello))

	if name, st := inspect(hello); st != found || name != "www.example.com" {
		t.Fatalf("got %q (state %d)", name, st)
	}
	// Every proper prefix either already shows the name or asks for more;
	// it must never be given up on, whatever the segment boundaries are.
	for i := 0; i < len(hello); i++ {
		name, st := inspect(hello[:i])
		if st == noMatch || st == found && name != "www.example.com" {
			t.Fatalf("prefix of %d bytes: got %q (state %d)", i, name, st)
		}
	}
	// Trailing bytes of the next record do not confuse it.
	if name, st := inspect(append(append([]byte{}, hello...), 0x17, 0x03, 0x03)); st != found || name != "www.example.com" {
		t.Fatalf("with trailing data: got %q (state %d)", name, st)
	}
}

func TestTLSWithoutSNI(t *testing.T) {
	hello := clientHello(t, "") // no server name -> no extension
	if name, st := inspect(hello); st != noMatch {
		t.Fatalf("got %q (state %d), want no match", name, st)
	}
}

func TestHTTPHost(t *testing.T) {
	cases := []struct {
		data string
		name string
		st   state
	}{
		{"GET / HTTP/1.1\r\nUser-Agent: x\r\nHost: Example.com:8080\r\n\r\n", "example.com", found},
		{"POST /a HTTP/1.1\r\nhost:  www.example.org\r\nContent-Length: 3\r\n\r\nabc", "www.example.org", found},
		{"GET / HTTP/1.1\r\nHost: exam", "", needMore}, // the header is cut off mid-name
		{"GET / HTTP/1.1\r\nUser-Agent: x\r\n\r\n", "", noMatch},
		{"GET / HTTP/1.1\r\nHost: 93.184.216.34\r\n\r\n", "", noMatch}, // an address is not a name
		{"GE", "", needMore},
		{"SSH-2.0-OpenSSH_9.6\r\n", "", noMatch},
		{"\x16\x03", "", needMore},
		{"\x05\x01\x00", "", noMatch},
	}
	for _, c := range cases {
		if name, st := inspect([]byte(c.data)); name != c.name || st != c.st {
			t.Errorf("inspect(%q) = %q, state %d; want %q, state %d", c.data, name, st, c.name, c.st)
		}
	}
}

func TestPeekReplaysTheStream(t *testing.T) {
	hello := clientHello(t, "split.example.com")
	payload := append(append([]byte{}, hello...), []byte("application data that follows")...)

	client, server := net.Pipe()
	go func() {
		// Deliver in small pieces, as separate TCP segments would arrive.
		for i := 0; i < len(payload); i += 97 {
			_, _ = client.Write(payload[i:min(i+97, len(payload))])
		}
		client.Close()
	}()

	conn, name := Peek(server, 2*time.Second)
	if name != "split.example.com" {
		t.Fatalf("name = %q", name)
	}
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("the stream was altered: got %d bytes, want %d", len(got), len(payload))
	}
}

func TestPeekGivesUpOnSilentClients(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()

	start := time.Now()
	conn, name := Peek(server, 100*time.Millisecond)
	if elapsed := time.Since(start); name != "" || elapsed < 80*time.Millisecond || elapsed > time.Second {
		t.Fatalf("name = %q after %v", name, elapsed)
	}
	// The connection is still usable afterwards: the deadline was cleared.
	go func() { _, _ = client.Write([]byte("late")) }()
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "late" {
		t.Fatalf("read after peek: %q, %v", buf, err)
	}
}
