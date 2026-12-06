// Command devproxy is a throwaway upstream proxy for development: it accepts
// SOCKS5 and HTTP on one port and connects directly. Point a Netro profile at
// it to exercise the whole client without a real server.
//
//	go run ./cmd/devproxy -listen 127.0.0.1:18080
package main

import (
	"context"
	"flag"
	"log"
	"net"

	"netro/internal/inbound"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:18080", "address to listen on")
	flag.Parse()

	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		log.Printf("CONNECT %s", address)
		var d net.Dialer
		return d.DialContext(ctx, network, address)
	}
	srv, err := inbound.Listen(*listen, dial, log.Printf)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("dev proxy (SOCKS5 + HTTP, no auth, TCP only) on %s", srv.Addr())
	select {}
}
