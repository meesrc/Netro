// Package quictest produces the datagrams a real QUIC client opens a
// connection with, for tests of the QUIC sniffer and of its callers.
package quictest

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"golang.org/x/net/quic"
)

// ClientFlight starts a QUIC client (golang.org/x/net/quic, an
// implementation independent of the sniffer) towards a socket nobody
// answers on, and returns the datagrams it sends first.
func ClientFlight(t *testing.T, serverName string) [][]byte {
	t.Helper()
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	config := &quic.Config{TLSConfig: &tls.Config{
		ServerName: serverName,
		NextProtos: []string{"h3"},
		MinVersion: tls.VersionTLS13,
	}}
	client, err := quic.Listen("udp", "127.0.0.1:0", config)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = client.Dial(ctx, "udp", server.LocalAddr().String(), config) // never completes
	}()
	defer func() {
		cancel()
		<-done
		closeCtx, stop := context.WithTimeout(context.Background(), time.Second)
		_ = client.Close(closeCtx)
		stop()
	}()

	var flight [][]byte
	buf := make([]byte, 65535)
	_ = server.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		n, _, err := server.ReadFrom(buf)
		if err != nil {
			break
		}
		flight = append(flight, append([]byte(nil), buf[:n]...))
		// The rest of the flight follows at once; retransmissions come
		// much later and are not wanted.
		_ = server.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	}
	if len(flight) == 0 {
		t.Fatal("the QUIC client sent nothing")
	}
	return flight
}
