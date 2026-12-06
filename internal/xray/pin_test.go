package xray

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// selfSigned starts a TLS server with a certificate no one vouches for, and
// reports on the channel how each handshake with it ended.
func selfSigned(t *testing.T, name string) (port int, leaf []byte, handshakes chan error) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	handshakes = make(chan error, 16)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				handshakes <- c.(*tls.Conn).Handshake()
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, der, handshakes
}

// What the real core makes of a server with a self-signed certificate.
//
//	NETRO_TEST_XRAY_CORE=path/to/folder go test -run TestSelfSignedThroughCore -v ./internal/xray
func TestSelfSignedThroughCore(t *testing.T) {
	dir := os.Getenv("NETRO_TEST_XRAY_CORE")
	if dir == "" {
		t.Skip("set NETRO_TEST_XRAY_CORE to a folder with the core")
	}
	for _, c := range []struct{ name, query string }{
		{"no pin", "&sni=pin.test"},
		{"pinned", "&sni=pin.test&pcs=PIN"},
		{"pinned, another name", "&sni=other.test&pcs=PIN"},
		{"pinned, no name", "&pcs=PIN"},
		{"a wrong pin", "&sni=pin.test&pcs=" + hex.EncodeToString(make([]byte, 32))},
		{"allowInsecure, as it is", "&sni=pin.test&allowInsecure=1"},
		{"allowInsecure, pinned by the app", "&sni=pin.test&allowInsecure=1&APP"},
	} {
		// A server of its own for each, so that no retry of one is taken for another.
		port, der, handshakes := selfSigned(t, "pin.test")
		sum := sha256.Sum256(der)
		link := fmt.Sprintf("trojan://pw@127.0.0.1:%d?security=tls&type=tcp%s", port, strings.ReplaceAll(c.query, "PIN", hex.EncodeToString(sum[:])))
		o, err := Parse(strings.TrimSuffix(link, "&APP"))
		if err == nil && strings.HasSuffix(link, "&APP") {
			o, err = o.Pinned(func(address, name string) (string, error) {
				return FetchPin(context.Background(), (&net.Dialer{}).DialContext, address, name)
			})
			<-handshakes // the one that asked for the certificate; the core's comes next
		}
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		wanted := map[string]bool{"pinned": true, "pinned, another name": true, "pinned, no name": true, "allowInsecure, pinned by the app": true}[c.name]
		core, err := Start(dir, o, func(string, ...any) {})
		if err != nil {
			t.Logf("%-34s the core did not start: %.120s", c.name, err)
			if wanted {
				t.Errorf("%s: the core did not start", c.name)
			}
			continue
		}
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", core.Port), 3*time.Second)
		if err == nil {
			// SOCKS5: no authentication, then CONNECT example.com:80.
			_, _ = conn.Write([]byte{5, 1, 0, 5, 1, 0, 3, 11, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm', 0, 80})
			_, _ = conn.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
		}
		select {
		case err := <-handshakes:
			t.Logf("%-34s handshake: %v", c.name, err)
			if (err == nil) != wanted {
				t.Errorf("%s: handshake %v", c.name, err)
			}
		case <-time.After(6 * time.Second):
			t.Errorf("%s: the core never connected", c.name)
		}
		if conn != nil {
			conn.Close()
		}
		core.Stop()
	}
}

// Without a core: "do not verify" becomes the SHA-256 of what the server
// shows, in links and in JSON, and a configuration that verifies is left alone.
func TestPinned(t *testing.T) {
	port, der, _ := selfSigned(t, "pin.test")
	sum := sha256.Sum256(der)
	want := hex.EncodeToString(sum[:])
	fetch := func(address, name string) (string, error) {
		if name != "pin.test" {
			t.Errorf("asked under the name %q", name)
		}
		return FetchPin(context.Background(), (&net.Dialer{}).DialContext, address, name)
	}
	vmess := "vmess://" + base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf(`{"v":"2","add":"127.0.0.1","port":%d,"id":"11111111-2222-3333-4444-555555555555","net":"ws","tls":"tls","sni":"pin.test","allowInsecure":"1"}`, port)))
	for name, text := range map[string]string{
		"trojan link": fmt.Sprintf("trojan://pw@127.0.0.1:%d?security=tls&sni=pin.test&allowInsecure=1", port),
		"vless link":  fmt.Sprintf("vless://11111111-2222-3333-4444-555555555555@127.0.0.1:%d?security=tls&type=ws&sni=pin.test&allowInsecure=true", port),
		"vmess link":  vmess,
		"JSON":        fmt.Sprintf(`{"protocol":"trojan","settings":{"servers":[{"address":"127.0.0.1","port":%d,"password":"pw"}]},"streamSettings":{"security":"tls","tlsSettings":{"serverName":"pin.test","allowInsecure":true}}}`, port),
	} {
		o, err := Parse(text)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !o.SkipsVerification() {
			t.Errorf("%s: not seen as skipping verification", name)
			continue
		}
		pinned, err := o.Pinned(fetch)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		settings := pinned.config["outbounds"].([]any)[0].(map[string]any)["streamSettings"].(map[string]any)["tlsSettings"].(map[string]any)
		if settings["pinnedPeerCertSha256"] != want || settings["allowInsecure"] != nil {
			t.Errorf("%s: TLS settings %v", name, settings)
		}
		if pinned.SkipsVerification() || !o.SkipsVerification() {
			t.Errorf("%s: the copy still skips, or the original was changed", name)
		}
	}
	for name, text := range map[string]string{
		"a link that verifies":    fmt.Sprintf("trojan://pw@127.0.0.1:%d?security=tls&sni=pin.test", port),
		"a link with its own pin": fmt.Sprintf("trojan://pw@127.0.0.1:%d?security=tls&allowInsecure=1&pcs=%s", port, strings.Repeat("ab", 32)),
	} {
		o, err := Parse(text)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if same, err := o.Pinned(func(string, string) (string, error) {
			t.Errorf("%s: the certificate was asked for", name)
			return "", nil
		}); err != nil || same != o {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A server that cannot be reached: the reason, not a core that fails later.
	o, _ := Parse("trojan://pw@127.0.0.1:1?security=tls&allowInsecure=1")
	if _, err := o.Pinned(fetch2(t)); err == nil || !strings.Contains(err.Error(), "could not get the certificate") {
		t.Errorf("an unreachable server: %v", err)
	}
}

func fetch2(t *testing.T) func(string, string) (string, error) {
	return func(address, name string) (string, error) {
		return FetchPin(context.Background(), (&net.Dialer{Timeout: 2 * time.Second}).DialContext, address, name)
	}
}
