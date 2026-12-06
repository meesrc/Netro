package service

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"netro/internal/config"
	"netro/internal/engine"
	"netro/internal/logx"
)

// counted counts what a client gets out of and puts into its tunnel.
type counted struct {
	net.Conn
	sent, received *atomic.Uint64
}

func (c counted) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.received.Add(uint64(n))
	return n, err
}

func (c counted) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.sent.Add(uint64(n))
	return n, err
}

type zeroes struct{}

func (zeroes) Read(p []byte) (int, error) { clear(p); return len(p), nil }

// TestLiveRates compares the upload and download rates that the interface
// is sent every second with the rates a client measures itself over the
// same moments, through a real server. Opt-in like engine.TestLiveCounters,
// and for the same reason:
//
//	NETRO_TEST_LIVE=path/to/data/config.json go test -run TestLiveRates -v ./internal/service
//
// As in the app, the status is also asked for in between (the interface
// does after every action), which must not upset the figures.
func TestLiveRates(t *testing.T) {
	path := os.Getenv("NETRO_TEST_LIVE")
	if path == "" {
		t.Skip("set NETRO_TEST_LIVE to a config.json to run")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var theirs config.Config
	if err := json.Unmarshal(data, &theirs); err != nil {
		t.Fatal(err)
	}
	profile := theirs.Find(theirs.ActiveID)
	if profile == nil {
		t.Fatal("the config has no active server")
	}

	dir := t.TempDir()
	cfg := config.Default()
	cfg.Profiles = []config.Profile{*profile}
	cfg.ActiveID = profile.ID
	cfg.Settings.RuleID = config.RuleGlobal
	cfg.Settings.MixedPort = 17894
	log := logx.New(100)

	var sent, received atomic.Uint64
	type sample struct {
		at           time.Time
		sent, got    uint64
		up, down     uint64 // as reported
		wantUp, want float64
		measured     bool
		elapsed      float64 // seconds measured over, when measured
	}
	var mu sync.Mutex
	var samples []sample
	var last sample
	// record notes one status together with what the client has seen by
	// now, and works out what the rates should be: over the time since the
	// last measurement if that is at least half a second, else unchanged.
	record := func(st Status) {
		mu.Lock()
		defer mu.Unlock()
		now := sample{at: time.Now(), sent: sent.Load(), got: received.Load(), up: st.UploadRate, down: st.DownloadRate}
		if !st.Running {
			return
		}
		if last.at.IsZero() {
			last = now
			return
		}
		if elapsed := now.at.Sub(last.at).Seconds(); elapsed >= 0.5 {
			now.wantUp = float64(now.sent-last.sent) / elapsed
			now.want = float64(now.got-last.got) / elapsed
			now.measured, now.elapsed = true, elapsed
			last = now
		} else {
			now.wantUp, now.want = last.wantUp, last.want
		}
		samples = append(samples, now)
	}

	var s *Service
	s = &Service{
		store:  config.NewStoreAt(filepath.Join(dir, "config.json")),
		log:    log,
		engine: engine.New(log, dir),
		cfg:    cfg,
		Quit:   func() {},
		stop:   make(chan struct{}),
	}
	s.Emit = func(name string, payload any) {
		if st, ok := payload.(Status); ok && name == EventStatus {
			record(st)
			// ... and once more in between, as the interface would.
			time.AfterFunc(700*time.Millisecond, func() { record(s.GetStatus()) })
		}
	}
	if err := s.Connect(); err != nil {
		t.Fatal(err)
	}
	defer s.Disconnect()
	go s.tick()
	defer close(s.stop)

	fetch := func(method, target string, body int) {
		const host = "speed.cloudflare.com"
		conn, err := net.DialTimeout("tcp", "127.0.0.1:17894", 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(120 * time.Second))
		fmt.Fprintf(conn, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", host, host)
		if resp, err := http.ReadResponse(bufio.NewReader(conn), nil); err != nil || resp.StatusCode != 200 {
			t.Fatalf("CONNECT: %v", err)
		}
		tc := tls.Client(counted{conn, &sent, &received}, &tls.Config{ServerName: host})
		fmt.Fprintf(tc, "%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\nContent-Length: %d\r\n\r\n", method, target, host, body)
		if body > 0 {
			if _, err := io.CopyN(tc, zeroes{}, int64(body)); err != nil {
				t.Fatal(err)
			}
		}
		if n, err := io.Copy(io.Discard, tc); n == 0 {
			t.Fatalf("no response: %v", err)
		}
	}
	fetch("GET", "/__down?bytes=40000000", 0)
	fetch("POST", "/__up", 8_000_000)
	time.Sleep(2500 * time.Millisecond) // and back to nothing

	mu.Lock()
	defer mu.Unlock()
	if len(samples) < 6 {
		t.Fatalf("only %d status updates were seen", len(samples))
	}
	// A packet can be counted by the app in one second and reach the client
	// in the next, so allow a little either way.
	close := func(reported uint64, want float64) bool {
		diff := float64(reported) - want
		return diff <= want*0.02+96<<10 && -diff <= want*0.02+96<<10
	}
	// Uploads are compared in total only: the client has "sent" what it
	// handed to this machine, which the app passes on, and counts, a moment
	// later; a burst is spread over the next second or two.
	var peakDown, peakUp uint64
	var totalUp, totalDown float64
	for _, x := range samples {
		if x.measured {
			totalUp += float64(x.up) * x.elapsed
			totalDown += float64(x.down) * x.elapsed
		}
		kind := "kept    "
		if x.measured {
			kind = "measured"
		}
		t.Logf("%s  download: shown %9d B/s, client %9.0f B/s   upload: shown %9d B/s, client %9.0f B/s", kind, x.down, x.want, x.up, x.wantUp)
		if !close(x.down, x.want) {
			t.Errorf("the rate shown differs from what the client measured")
		}
		peakDown, peakUp = max(peakDown, x.down), max(peakUp, x.up)
	}
	t.Logf("rate x time, summed: upload %.0f of %d bytes sent, download %.0f of %d received", totalUp, sent.Load(), totalDown, received.Load())
	if d := totalUp/float64(sent.Load()) - 1; d > 0.02 || d < -0.02 {
		t.Errorf("the upload rates add up to %.0f bytes, the client sent %d", totalUp, sent.Load())
	}
	if d := totalDown/float64(received.Load()) - 1; d > 0.02 || d < -0.02 {
		t.Errorf("the download rates add up to %.0f bytes, the client received %d", totalDown, received.Load())
	}
	if peakDown < 100<<10 || peakUp < 100<<10 {
		t.Errorf("no real traffic was measured (peaks %d down, %d up)", peakDown, peakUp)
	}
	if end := samples[len(samples)-1]; end.down != 0 || end.up != 0 {
		t.Errorf("with nothing going on, %d B/s down and %d B/s up are shown", end.down, end.up)
	}
}
