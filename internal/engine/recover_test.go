package engine

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"

	"netro/internal/logx"
)

// A marker is left alone while its port is being served: that is another
// copy of the app with a session running, not the remains of a crash.
func TestRecoverLeavesARunningInstanceAlone(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	dir := t.TempDir()
	marker := filepath.Join(dir, "sysproxy.active")
	write := func() {
		if err := os.WriteFile(marker, []byte(fmt.Sprintf(`{"port":%d}`, port)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	e := New(logx.New(10), dir)

	write()
	e.RecoverSystemProxy()
	if _, err := os.Stat(marker); err != nil {
		t.Error("the marker of a running instance was removed")
	}

	// Nobody there any more, and the system proxy does not point at the
	// port: the marker is stale and goes, without anything being changed.
	ln.Close()
	e.RecoverSystemProxy()
	if _, err := os.Stat(marker); err == nil {
		t.Error("a stale marker was kept")
	}
}
