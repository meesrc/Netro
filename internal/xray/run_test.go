package xray

import (
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The test binary doubles as a fake core: copied to where the core belongs
// and started with fakeCoreEnv set, it reads its configuration like the real
// one and does what the file "mode" in its folder says:
//
//	serve     listen on the inbound's port and answer SOCKS5 greetings
//	longline  print a line longer than the reader takes, then serve
//	die       print a line and exit at once
const fakeCoreEnv = "NETRO_FAKE_XRAY_CORE"

func TestMain(m *testing.M) {
	if os.Getenv(fakeCoreEnv) != "" {
		fakeCore()
		return
	}
	os.Exit(m.Run())
}

func fakeCore() {
	mode, _ := os.ReadFile("mode")
	var config struct {
		Inbounds []struct {
			Port int `json:"port"`
		} `json:"inbounds"`
	}
	data, _ := io.ReadAll(os.Stdin)
	if json.Unmarshal(data, &config) != nil || len(config.Inbounds) == 0 {
		os.Exit(2)
	}
	switch strings.TrimSpace(string(mode)) {
	case "die":
		os.Stdout.WriteString("fake core: dying\n")
		os.Exit(1)
	case "longline":
		os.Stdout.WriteString(strings.Repeat("x", 3<<20) + "\n")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(config.Inbounds[0].Port))
	if err != nil {
		os.Stdout.WriteString("fake core: " + err.Error() + "\n")
		os.Exit(1)
	}
	os.Stdout.WriteString("fake core: listening\n")
	for {
		c, err := ln.Accept()
		if err != nil {
			os.Exit(0)
		}
		go func() {
			defer c.Close()
			var greeting [3]byte
			if _, err := io.ReadFull(c, greeting[:]); err == nil {
				c.Write([]byte{5, 0})
			}
			io.Copy(io.Discard, c)
		}()
	}
}

// fakeCoreDir returns a folder holding the fake core, in the given mode.
func fakeCoreDir(t *testing.T, mode string) string {
	t.Helper()
	t.Setenv(fakeCoreEnv, "1")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	data, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(Binary(dir), data, 0o755); err != nil {
		t.Fatal(err)
	}
	setMode(t, dir, mode)
	return dir
}

func setMode(t *testing.T, dir, mode string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "mode"), []byte(mode), 0o600); err != nil {
		t.Fatal(err)
	}
}

func fakeOutline(t *testing.T) *Outline {
	t.Helper()
	o, err := Parse(`{"protocol":"socks","settings":{"servers":[{"address":"192.0.2.1","port":1080}]}}`)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

// A core that keeps dying is given up on, and that is told: the session in
// front of it has to know that its way out is gone.
func TestCoreGivenUpIsReported(t *testing.T) {
	defer func(d, m time.Duration, n int) { restartDelay, restartMaxDelay, restartGiveUp = d, m, n }(restartDelay, restartMaxDelay, restartGiveUp)
	restartDelay, restartMaxDelay, restartGiveUp = 10*time.Millisecond, 20*time.Millisecond, 3

	dir := fakeCoreDir(t, "serve")
	core, err := Start(dir, fakeOutline(t), t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer core.Stop()
	select {
	case <-core.Failed():
		t.Fatal("reported as failed while it runs")
	default:
	}
	setMode(t, dir, "die")
	core.kill()
	select {
	case <-core.Failed():
	case <-time.After(30 * time.Second):
		t.Fatal("a core that keeps dying was not reported as given up")
	}
}

// Stopping a core is not a failure.
func TestCoreStoppedIsNotFailed(t *testing.T) {
	core, err := Start(fakeCoreDir(t, "serve"), fakeOutline(t), t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	core.Stop()
	select {
	case <-core.Failed():
		t.Fatal("a stopped core was reported as failed")
	case <-time.After(200 * time.Millisecond):
	}
}

// A line longer than the reader takes must not leave the core blocked on its
// output: it would never get as far as listening.
func TestCoreOutputLongLine(t *testing.T) {
	core, err := Start(fakeCoreDir(t, "longline"), fakeOutline(t), func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	core.Stop()
}

// Something else listening on the port does not pass for the core.
func TestSpeaksSOCKS(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
			}()
		}
	}()
	if speaksSOCKS(ln.Addr().String()) {
		t.Error("an HTTP server passed for a SOCKS5 one")
	}
}

func TestConfigTimeouts(t *testing.T) {
	level := func(o *Outline) map[string]any {
		t.Helper()
		raw, err := o.Config(4321)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Policy struct {
				Levels map[string]map[string]any `json:"levels"`
			} `json:"policy"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		return doc.Policy.Levels["0"]
	}
	got := level(fakeOutline(t))
	if got["connIdle"] != float64(3600) || got["uplinkOnly"] != float64(120) || got["downlinkOnly"] != float64(120) {
		t.Errorf("defaults: %v", got)
	}
	// What the configuration sets itself is kept.
	own, err := Parse(`{"policy":{"levels":{"0":{"connIdle":60,"bufferSize":4}},"system":{"statsOutboundUplink":true}},
		"outbounds":[{"protocol":"socks","settings":{"servers":[{"address":"192.0.2.1","port":1080}]}}]}`)
	if err != nil {
		t.Fatal(err)
	}
	got = level(own)
	if got["connIdle"] != float64(60) || got["bufferSize"] != float64(4) || got["downlinkOnly"] != float64(120) {
		t.Errorf("with the configuration's own policy: %v", got)
	}
}

// A core that stops is started again on the same port; one whose port was
// taken meanwhile is given up on at once.
func TestCoreRestartAndTakenPort(t *testing.T) {
	defer func(d time.Duration) { restartDelay = d }(restartDelay)
	restartDelay = 10 * time.Millisecond

	core, err := Start(fakeCoreDir(t, "serve"), fakeOutline(t), t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer core.Stop()
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(core.Port))
	// A connection that is open when the core goes.
	held, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	core.kill()
	deadline := time.Now().Add(15 * time.Second)
	for !speaksSOCKS(address) {
		if time.Now().After(deadline) {
			t.Fatal("not started again")
		}
		time.Sleep(50 * time.Millisecond)
	}
	select {
	case <-core.Failed():
		t.Fatal("reported as failed after a restart")
	default:
	}

	// Now someone else takes the port while it is down.
	core.mu.Lock()
	exited := core.exited
	core.mu.Unlock()
	core.kill()
	<-exited
	thief, err := net.Listen("tcp", address)
	if err != nil {
		t.Skipf("could not take the port: %v", err)
	}
	defer thief.Close()
	select {
	case <-core.Failed():
	case <-time.After(10 * time.Second):
		t.Fatal("a core whose port was taken was not given up on")
	}
}
