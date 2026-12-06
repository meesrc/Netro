package engine

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"testing"
	"time"

	"netro/internal/config"
	"netro/internal/logx"
)

// freePort returns a TCP port nothing listens on.
func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// WAN access is a port of its own that asks everybody for the username and
// password, next to the local port, which goes on asking nobody.
func TestWanAccessPort(t *testing.T) {
	settings := config.Default().Settings
	settings.Mode = "none" // neither the system proxy nor TUN: the machine is left alone
	settings.MixedPort = freePort(t)
	settings.AllowWAN = true
	settings.WanHost = "127.0.0.1"
	settings.WanPort = freePort(t)
	settings.ProxyUser, settings.ProxyPass = "me", "mine"
	// A server nobody listens on: requests get as far as the proxy and fail there.
	profile := config.Profile{ID: "p", Name: "p", Type: config.ProxySOCKS5, Host: "127.0.0.1", Port: freePort(t)}

	e := New(logx.New(50), t.TempDir())
	if err := e.Start(Options{Profile: profile, Settings: settings}); err != nil {
		t.Fatal(err)
	}
	defer e.Stop()

	status := func(port int, auth string) int {
		t.Helper()
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(20 * time.Second))
		fmt.Fprintf(c, "GET http://example.invalid/ HTTP/1.1\r\nHost: example.invalid\r\n%s\r\n", auth)
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	basic := func(u, p string) string {
		return "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(u+":"+p)) + "\r\n"
	}
	if code := status(settings.WanPort, ""); code != http.StatusProxyAuthRequired {
		t.Errorf("the WAN port without a password: %d", code)
	}
	if code := status(settings.WanPort, basic("me", "wrong")); code != http.StatusProxyAuthRequired {
		t.Errorf("the WAN port with a wrong password: %d", code)
	}
	// Past the door, the request fails further on: the server is not there.
	if code := status(settings.WanPort, basic("me", "mine")); code != http.StatusBadGateway {
		t.Errorf("the WAN port with the password: %d", code)
	}
	if code := status(settings.MixedPort, ""); code != http.StatusBadGateway {
		t.Errorf("the local port, which asks nobody: %d", code)
	}

	// Without the option there is no such port.
	e.Stop()
	settings.AllowWAN = false
	if err := e.Start(Options{Profile: profile, Settings: settings}); err != nil {
		t.Fatal(err)
	}
	if c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", settings.WanPort), time.Second); err == nil {
		c.Close()
		t.Error("the WAN port is open without the option")
	}
}
