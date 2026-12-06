package xray

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"
)

// "Skip certificate verification" (allowInsecure in links and in Xray JSON)
// is something current cores refuse: they only accept a certificate that
// verifies, or one whose SHA-256 is given (pinnedPeerCertSha256). So the app
// does the skipping itself: before the core is started it asks the server
// for its certificate, whatever that is, and gives the core its SHA-256.
// For the connection that follows this trusts exactly as much as skipping
// would have; afterwards the core accepts only that one certificate.

// insecureOutbounds returns the outbounds whose TLS is to go unverified and
// have no pinned certificate yet. Only TLS over TCP: for Hysteria 2 (QUIC)
// the certificate cannot be asked for here.
func insecureOutbounds(config map[string]any) []map[string]any {
	var found []map[string]any
	for _, ob := range list(config["outbounds"]) {
		m, _ := ob.(map[string]any)
		stream, _ := m["streamSettings"].(map[string]any)
		settings, _ := stream["tlsSettings"].(map[string]any)
		if str(stream["security"]) != "tls" || settings["allowInsecure"] != true || str(settings["pinnedPeerCertSha256"]) != "" {
			continue
		}
		found = append(found, m)
	}
	return found
}

// serverOf returns where an outbound connects to.
func serverOf(outbound map[string]any) (host string, port int) {
	settings, _ := outbound["settings"].(map[string]any)
	for _, entry := range append(append(list(settings["vnext"]), list(settings["servers"])...), settings) {
		m, _ := entry.(map[string]any)
		if host = str(m["address"]); host != "" {
			return host, num(m["port"])
		}
	}
	return "", 0
}

// SkipsVerification reports whether the configuration asks for a server's
// certificate not to be verified (see Pinned).
func (o *Outline) SkipsVerification() bool { return len(insecureOutbounds(o.config)) > 0 }

// Pinned returns the outline with "do not verify the certificate" replaced
// by the SHA-256 of the certificate each such server shows now, which fetch
// gets (see FetchPin). An outline that verifies its servers is returned as
// it is.
func (o *Outline) Pinned(fetch func(address, serverName string) (string, error)) (*Outline, error) {
	if !o.SkipsVerification() {
		return o, nil
	}
	raw, err := json.Marshal(o.config)
	if err != nil {
		return nil, err
	}
	next := &Outline{Name: o.Name, Host: o.Host, Port: o.Port, Servers: o.Servers}
	if err := json.Unmarshal(raw, &next.config); err != nil {
		return nil, err
	}
	for _, outbound := range insecureOutbounds(next.config) {
		host, port := serverOf(outbound)
		if host == "" || port < 1 {
			return nil, errors.New("skipping certificate verification: the configuration does not say which server it is for")
		}
		settings := outbound["streamSettings"].(map[string]any)["tlsSettings"].(map[string]any)
		name := str(settings["serverName"])
		if name == "" {
			name = host
		}
		pin, err := fetch(net.JoinHostPort(host, strconv.Itoa(port)), name)
		if err != nil {
			return nil, fmt.Errorf("skipping certificate verification: could not get the certificate of %s: %w", host, err)
		}
		delete(settings, "allowInsecure")
		settings["pinnedPeerCertSha256"] = pin
	}
	return next, nil
}

// FetchPin connects to address the way dial does, asks for the server's
// certificate under serverName without verifying it, and returns its
// SHA-256 in the form the core takes.
func FetchPin(ctx context.Context, dial func(ctx context.Context, network, address string) (net.Conn, error), address, serverName string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := dial(ctx, "tcp", address)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	// Not verified on purpose: this is what the user asked for.
	client := tls.Client(conn, &tls.Config{ServerName: serverName, InsecureSkipVerify: true})
	if err := client.HandshakeContext(ctx); err != nil {
		return "", err
	}
	certs := client.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return "", errors.New("the server showed no certificate")
	}
	sum := sha256.Sum256(certs[0].Raw)
	return hex.EncodeToString(sum[:]), nil
}
