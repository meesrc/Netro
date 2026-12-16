package engine

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"netro/internal/config"
	"netro/internal/logx"
)

// A server whose certificate nobody vouches for, with "skip certificate
// verification": the real core gets through to it, and without the option it
// does not. Opt-in, because it needs the core:
//
//	NETRO_TEST_XRAY_CORE=path/to/folder go test -run TestSkipVerification -v ./internal/engine
func TestSkipVerification(t *testing.T) {
	dir := os.Getenv("NETRO_TEST_XRAY_CORE")
	if dir == "" {
		t.Skip("set NETRO_TEST_XRAY_CORE to a folder with the core")
	}
	for _, c := range []struct {
		name, query string
		through     bool
	}{
		{"verified", "", false},
		{"not verified", "&allowInsecure=1", true},
	} {
		// Data arriving means a TLS handshake was completed and used: asking
		// for the certificate alone sends none.
		var used atomic.Int32
		srv := httptest.NewUnstartedServer(http.NotFoundHandler())
		srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
			if s == http.StateActive {
				used.Add(1)
			}
		}
		srv.StartTLS()
		e := New(logx.New(50), t.TempDir())
		e.xrayDir = dir
		var lines []string
		logf := func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
		link := fmt.Sprintf("trojan://pw@%s?security=tls&sni=example.com&type=tcp%s", srv.Listener.Addr(), c.query)
		w, err := e.open([]config.Profile{{ID: "x", Name: "x", Type: config.ProxyXray, Xray: link}}, "", nil, nil, logf)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if conn, err := w.dialer.DialContext(ctx, "tcp", "example.com:80"); err == nil {
			_, _ = conn.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			_, _ = conn.Read(make([]byte, 1))
			conn.Close()
		}
		cancel()
		w.close()
		srv.Close()
		if got := used.Load() > 0; got != c.through {
			t.Errorf("%s: the core got through: %v", c.name, got)
		}
		if said := strings.Contains(strings.Join(lines, "\n"), "is not verified, as asked"); said != c.through {
			t.Errorf("%s: the log: %q", c.name, lines)
		}
	}
}
