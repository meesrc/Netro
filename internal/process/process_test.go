package process

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func self(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	return exe
}

func samePath(a, b string) bool {
	if ra, err := filepath.EvalSymlinks(a); err == nil {
		a = ra
	}
	return NormalizePath(a) == NormalizePath(b)
}

// The real thing, on whatever system the tests run on: connections made by
// this test binary must be traced back to it.
func TestFindOwnConnections(t *testing.T) {
	if !Supported {
		t.Skip("not supported on " + runtime.GOOS)
	}
	exe := self(t)

	for _, listen := range []string{"127.0.0.1:0", "[::1]:0"} {
		ln, err := net.Listen("tcp", listen)
		if err != nil {
			t.Logf("skipping %s: %v", listen, err)
			continue
		}
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			ln.Close()
			t.Fatal(err)
		}
		accepted, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		// What a proxy sees: the remote address of the accepted connection.
		source := accepted.RemoteAddr().(*net.TCPAddr).AddrPort()
		info, err := Find("tcp", source)
		if err != nil {
			t.Errorf("tcp %s: %v", source, err)
		} else if !samePath(info.Path, exe) || info.Name != filepath.Base(info.Path) {
			t.Errorf("tcp %s: found %+v, want %s", source, info, exe)
		}
		accepted.Close()
		conn.Close()
		ln.Close()
	}

	// UDP, bound to a specific address and to "any".
	for _, bind := range []string{"127.0.0.1:0", ":0"} {
		pc, err := net.ListenPacket("udp", bind)
		if err != nil {
			t.Fatal(err)
		}
		port := uint16(pc.LocalAddr().(*net.UDPAddr).Port)
		source := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
		info, err := Find("udp", source)
		if err != nil {
			t.Errorf("udp bound to %q: %v", bind, err)
		} else if !samePath(info.Path, exe) {
			t.Errorf("udp bound to %q: found %+v, want %s", bind, info, exe)
		}
		pc.Close()
	}

	// Nobody is there.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	free := ln.Addr().(*net.TCPAddr).AddrPort()
	ln.Close()
	if info, err := Find("tcp", free); !errors.Is(err, ErrNotFound) {
		t.Errorf("closed port: %+v, %v", info, err)
	}
}

// Addresses arrive in forms the systems' tables do not use.
func TestFindNormalizesTheAddress(t *testing.T) {
	if !Supported {
		t.Skip("not supported on " + runtime.GOOS)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	port := conn.LocalAddr().(*net.TCPAddr).AddrPort().Port()
	mapped := netip.AddrPortFrom(netip.MustParseAddr("::ffff:127.0.0.1"), port)
	if info, err := Find("tcp", mapped); err != nil || !samePath(info.Path, self(t)) {
		t.Errorf("IPv4-mapped source: %+v, %v", info, err)
	}
}

func TestParseProcNet(t *testing.T) {
	// As printed by a little-endian machine.
	const tcp = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 22222 1 0000000000000000 100 0 0 10 0
   1: 0A00A8C0:D431 5DB8D822:01BB 01 00000000:00000000 02:000003E8 00000000  1000        0 33333 2 0000000000000000 20 4 30 10 -1
   2: 0A00A8C0:C000 5DB8D822:01BB 06 00000000:00000000 03:00000A00 00000000     0        0 0 3 0000000000000000`
	const tcp6 = `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 44444 1 0000000000000000 100 0 0 10 0
   1: 0000000000000000FFFF00000A00A8C0:D432 0000000000000000FFFF00005DB8D822:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 55555 1 0000000000000000 20 4 30 10 -1
   2: B80D0120000000000000000001000000:D433 B80D0120000000000000000002000000:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 66666 1 0000000000000000 20 4 30 10 -1`
	const udp = `   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
 1234: 00000000:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000   108        0 77777 2 0000000000000000 0
 1235: 0A00A8C0:C350 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 88888 2 0000000000000000 0`

	pick := func(text, network, source string) uint64 {
		e, _ := pickSocket(parseProcNet(text, binary.LittleEndian), network, netip.MustParseAddrPort(source))
		return e.inode
	}
	for _, c := range []struct {
		text, network, source string
		inode                 uint64
	}{
		{tcp, "tcp", "127.0.0.1:8080", 22222},
		{tcp, "tcp", "192.168.0.10:54321", 33333},
		{tcp, "tcp", "192.168.0.10:49152", 0}, // closing, no inode left
		{tcp, "tcp", "192.168.0.11:54321", 0}, // right port, other address
		{tcp6, "tcp", "[::1]:80", 44444},
		{tcp6, "tcp", "192.168.0.10:54322", 55555}, // IPv4 on a dual-stack socket
		{tcp6, "tcp", "[2001:db8::1]:54323", 66666},
		{udp, "udp", "192.168.0.10:5353", 77777}, // bound to any address
		{udp, "udp", "192.168.0.10:50000", 88888},
		{udp, "tcp", "192.168.0.10:5353", 0}, // "any address" is a UDP habit
	} {
		if got := pick(c.text, c.network, c.source); got != c.inode {
			t.Errorf("%s %s: inode %d, want %d", c.network, c.source, got, c.inode)
		}
	}
	if e, _ := pickSocket(parseProcNet(tcp, binary.LittleEndian), "tcp", netip.MustParseAddrPort("127.0.0.1:8080")); e.uid != 1000 {
		t.Errorf("uid = %d", e.uid)
	}
	// A big-endian machine prints the same address the other way round.
	const tcpBE = `   0: 7F000001:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 99999 1 0`
	if e, ok := pickSocket(parseProcNet(tcpBE, binary.BigEndian), "tcp", netip.MustParseAddrPort("127.0.0.1:8080")); !ok || e.inode != 99999 {
		t.Errorf("big-endian: %+v", e)
	}
}

func TestFinderRemembers(t *testing.T) {
	calls := 0
	f := NewFinder()
	f.find = func(network string, source netip.AddrPort) (Info, error) {
		calls++
		if source.Port() == 1 {
			return Info{}, ErrNotFound
		}
		return Info{Name: "app", Path: "/opt/app"}, nil
	}
	a, b := netip.MustParseAddrPort("10.0.0.1:5000"), netip.MustParseAddrPort("10.0.0.1:1")
	for range 3 {
		if got := f.Lookup("udp", a); got.Name != "app" {
			t.Fatalf("got %+v", got)
		}
		if got := f.Lookup("udp", b); got != (Info{}) {
			t.Fatalf("unknown source: %+v", got)
		}
	}
	if calls != 2 {
		t.Errorf("%d lookups for two sources asked three times each", calls)
	}
	if f.Lookup("tcp", a); calls != 3 {
		t.Error("tcp and udp sources were confused")
	}
}

func TestSourceInContext(t *testing.T) {
	addr := netip.MustParseAddrPort("127.0.0.1:4000")
	if s, ok := SourceFrom(WithSource(context.Background(), "tcp", addr)); !ok || s.Network != "tcp" || s.Addr != addr {
		t.Errorf("got %+v, %v", s, ok)
	}
	if _, ok := SourceFrom(WithSource(context.Background(), "tcp", netip.AddrPort{})); ok {
		t.Error("an invalid address was recorded")
	}
}

func TestScan(t *testing.T) {
	root := t.TempDir()
	program, other := "tool", "notes.txt"
	if runtime.GOOS == "windows" {
		program = "Tool.EXE"
	}
	write := func(rel string, mode os.FileMode) {
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x"), mode); err != nil {
			t.Fatal(err)
		}
	}
	write(program, 0o755)
	write(filepath.Join("bin", "sub", program), 0o755)
	write(other, 0o644)
	write(filepath.Join("bin", "lib.so"), 0o755)
	write(filepath.Join("bin", "data.dll"), 0o644)
	deep := filepath.Join(strings.Split(strings.Repeat("d/", scanMaxDepth+1), "/")...)
	write(filepath.Join(deep, program), 0o755)

	found, truncated, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range found {
		rel, _ := filepath.Rel(root, e.Path)
		got = append(got, filepath.ToSlash(rel))
		if e.Name != program || !filepath.IsAbs(e.Path) {
			t.Errorf("entry %+v", e)
		}
	}
	want := []string{program, "bin/sub/" + program}
	if len(got) != 2 || !(got[0] == want[0] && got[1] == want[1] || got[0] == want[1] && got[1] == want[0]) {
		t.Errorf("found %v, want %v", got, want)
	}
	if !truncated {
		t.Error("a folder below the depth limit was skipped without saying so")
	}

	// A folder given by way of a link is scanned all the same.
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(root, link); err != nil {
		t.Logf("cannot make links here: %v", err)
	} else if viaLink, _, err := Scan(link); err != nil || len(viaLink) != 2 {
		t.Errorf("through a link: %d programs, %v", len(viaLink), err)
	}

	if _, _, err := Scan(filepath.Join(root, other)); err == nil {
		t.Error("a file was accepted as a folder")
	}
	if _, _, err := Scan(filepath.Join(root, "missing")); err == nil {
		t.Error("a missing folder was accepted")
	}
	if _, _, err := Scan("  "); err == nil {
		t.Error("an empty path was accepted")
	}
}
