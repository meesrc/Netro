//go:build darwin

package tunnel

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"netro/internal/logx"
)

// reach tries address over TCP and UDP and reports whether either was
// refused at once (what the guard does); silence means it went out, since
// the test addresses answer nobody.
func reach(address string) error {
	conn, err := net.DialTimeout("tcp", address, time.Second)
	if err == nil {
		conn.Close()
		return nil
	}
	var nerr net.Error
	if !errors.As(err, &nerr) || !nerr.Timeout() {
		return err
	}
	udp, err := net.Dial("udp", address)
	if err != nil {
		return err
	}
	defer udp.Close()
	if _, err := udp.Write([]byte("netro guard test")); err != nil {
		return err
	}
	_ = udp.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := udp.Read(make([]byte, 64)); err != nil && !errors.As(err, &nerr) {
		return err
	}
	return nil
}

// TestPFSendHelper is not a test: TestPFGuardBlocks runs the test binary as
// another user to make the connection from there.
func TestPFSendHelper(t *testing.T) {
	address := os.Getenv("NETRO_PF_SEND")
	if address == "" {
		t.Skip("helper")
	}
	if err := reach(address); err != nil {
		os.Exit(3)
	}
	os.Exit(0)
}

// reachAs runs reach(address) as the user nobody.
func reachAs(t *testing.T, address string) error {
	t.Helper()
	nobody, err := user.Lookup("nobody")
	if err != nil {
		t.Skip(err)
	}
	uid, _ := strconv.ParseInt(nobody.Uid, 10, 64)
	gid, _ := strconv.ParseInt(nobody.Gid, 10, 64)
	cmd := exec.Command(os.Args[0], "-test.run=^TestPFSendHelper$")
	cmd.Env = append(os.Environ(), "NETRO_PF_SEND="+address)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
	return cmd.Run()
}

// The pf rules installed for real, with lo0 standing in for the tunnel, so
// that the physical adapter is "around" it. While they are in force, every
// program not run as root is cut off from public addresses for a moment, so
// the test only runs when asked to (NETRO_PF_TEST=1), as root.
func TestPFGuardBlocks(t *testing.T) {
	if os.Getenv("NETRO_PF_TEST") != "1" {
		t.Skip("set NETRO_PF_TEST=1 to load the pf rules (needs root)")
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	const public = "192.0.2.1:9" // TEST-NET-1: routed out of the default gateway, answered by nobody
	if err := reachAs(t, public); err != nil {
		t.Skipf("no route to a public address to begin with: %v", err)
	}
	state := filepath.Join(t.TempDir(), "tunguard.active")
	g, err := installGuard("lo0", state)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(state); err != nil {
		t.Errorf("no state file while the rules are in force: %v", err)
	}
	blocked := reachAs(t, public)
	local := reachAs(t, "192.168.255.254:9")
	asRoot := reach(public)
	if err := g.Close(); err != nil {
		t.Fatal(err)
	}
	if blocked == nil {
		t.Error("a program not run as root reached a public address around the tunnel")
	}
	if local != nil {
		t.Errorf("the local network was blocked: %v", local)
	}
	if asRoot != nil {
		t.Errorf("root (Netro) was blocked: %v", asRoot)
	}
	if err := reachAs(t, public); err != nil {
		t.Errorf("still blocked after Close: %v", err)
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Errorf("state file left after Close: %v", err)
	}
}

// A crashed run's rules are found through the state file and removed.
func TestPFRecoverGuard(t *testing.T) {
	if os.Getenv("NETRO_PF_TEST") != "1" {
		t.Skip("set NETRO_PF_TEST=1 to load the pf rules (needs root)")
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	const public = "192.0.2.1:9"
	if err := reachAs(t, public); err != nil {
		t.Skipf("no route to a public address to begin with: %v", err)
	}
	state := filepath.Join(t.TempDir(), "tunguard.active")
	if _, err := installGuard("lo0", state); err != nil {
		t.Fatal(err)
	}
	// The guard is dropped without Close, as in a crash.
	RecoverGuard(state, logx.New(10))
	if err := reachAs(t, public); err != nil {
		t.Errorf("still blocked after RecoverGuard: %v", err)
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Errorf("state file left: %v", err)
	}
}
