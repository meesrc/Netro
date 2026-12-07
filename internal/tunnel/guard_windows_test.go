//go:build windows

package tunnel

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

	"netro/internal/logx"
)

// The structures handed to WFP must match the C layout exactly. The figures
// are those of fwpmtypes.h as measured by the WireGuard for Windows project.
func TestGuardLayout(t *testing.T) {
	type field struct {
		name      string
		got, want uintptr
	}
	var f fwpmFilter0
	var c fwpmFilterCondition0
	var s fwpmSession0
	var l fwpmSublayer0
	var checks []field
	if unsafe.Sizeof(uintptr(0)) == 8 {
		checks = []field{
			{"FWPM_FILTER0 size", unsafe.Sizeof(f), 200},
			{"FWPM_FILTER0.flags", unsafe.Offsetof(f.flags), 32},
			{"FWPM_FILTER0.providerKey", unsafe.Offsetof(f.providerKey), 40},
			{"FWPM_FILTER0.layerKey", unsafe.Offsetof(f.layerKey), 64},
			{"FWPM_FILTER0.subLayerKey", unsafe.Offsetof(f.subLayerKey), 80},
			{"FWPM_FILTER0.weight", unsafe.Offsetof(f.weight), 96},
			{"FWPM_FILTER0.numFilterConditions", unsafe.Offsetof(f.numFilterConditions), 112},
			{"FWPM_FILTER0.filterCondition", unsafe.Offsetof(f.filterCondition), 120},
			{"FWPM_FILTER0.action", unsafe.Offsetof(f.action), 128},
			{"FWPM_FILTER0.providerContextKey", unsafe.Offsetof(f.providerContextKey), 152},
			{"FWPM_FILTER0.reserved", unsafe.Offsetof(f.reserved), 168},
			{"FWPM_FILTER0.filterID", unsafe.Offsetof(f.filterID), 176},
			{"FWPM_FILTER0.effectiveWeight", unsafe.Offsetof(f.effectiveWeight), 184},
			{"FWPM_FILTER_CONDITION0 size", unsafe.Sizeof(c), 40},
			{"FWPM_FILTER_CONDITION0.matchType", unsafe.Offsetof(c.matchType), 16},
			{"FWPM_FILTER_CONDITION0.conditionValue", unsafe.Offsetof(c.value), 24},
			{"FWPM_SESSION0 size", unsafe.Sizeof(s), 72},
			{"FWPM_SESSION0.flags", unsafe.Offsetof(s.flags), 32},
			{"FWPM_SESSION0.txnWaitTimeoutInMSec", unsafe.Offsetof(s.txnWaitTimeoutInMSec), 36},
			{"FWPM_SESSION0.sid", unsafe.Offsetof(s.sid), 48},
			{"FWPM_SESSION0.kernelMode", unsafe.Offsetof(s.kernelMode), 64},
			{"FWPM_SUBLAYER0 size", unsafe.Sizeof(l), 72},
			{"FWPM_SUBLAYER0.providerKey", unsafe.Offsetof(l.providerKey), 40},
			{"FWPM_SUBLAYER0.providerData", unsafe.Offsetof(l.providerData), 48},
			{"FWPM_SUBLAYER0.weight", unsafe.Offsetof(l.weight), 64},
			{"FWP_VALUE0 size", unsafe.Sizeof(fwpValue0{}), 16},
		}
	} else {
		checks = []field{
			{"FWPM_FILTER0 size", unsafe.Sizeof(f), 152},
			{"FWPM_FILTER0.flags", unsafe.Offsetof(f.flags), 24},
			{"FWPM_FILTER0.providerKey", unsafe.Offsetof(f.providerKey), 28},
			{"FWPM_FILTER0.layerKey", unsafe.Offsetof(f.layerKey), 40},
			{"FWPM_FILTER0.subLayerKey", unsafe.Offsetof(f.subLayerKey), 56},
			{"FWPM_FILTER0.weight", unsafe.Offsetof(f.weight), 72},
			{"FWPM_FILTER0.numFilterConditions", unsafe.Offsetof(f.numFilterConditions), 80},
			{"FWPM_FILTER0.filterCondition", unsafe.Offsetof(f.filterCondition), 84},
			{"FWPM_FILTER0.action", unsafe.Offsetof(f.action), 88},
			{"FWPM_FILTER0.providerContextKey", unsafe.Offsetof(f.providerContextKey), 112},
			{"FWPM_FILTER0.reserved", unsafe.Offsetof(f.reserved), 128},
			{"FWPM_FILTER0.filterID", unsafe.Offsetof(f.filterID), 136},
			{"FWPM_FILTER0.effectiveWeight", unsafe.Offsetof(f.effectiveWeight), 144},
			{"FWPM_FILTER_CONDITION0 size", unsafe.Sizeof(c), 28},
			{"FWPM_FILTER_CONDITION0.matchType", unsafe.Offsetof(c.matchType), 16},
			{"FWPM_FILTER_CONDITION0.conditionValue", unsafe.Offsetof(c.value), 20},
			{"FWPM_SESSION0 size", unsafe.Sizeof(s), 48},
			{"FWPM_SESSION0.flags", unsafe.Offsetof(s.flags), 24},
			{"FWPM_SESSION0.txnWaitTimeoutInMSec", unsafe.Offsetof(s.txnWaitTimeoutInMSec), 28},
			{"FWPM_SESSION0.sid", unsafe.Offsetof(s.sid), 36},
			{"FWPM_SESSION0.kernelMode", unsafe.Offsetof(s.kernelMode), 44},
			{"FWPM_SUBLAYER0 size", unsafe.Sizeof(l), 44},
			{"FWPM_SUBLAYER0.providerKey", unsafe.Offsetof(l.providerKey), 28},
			{"FWPM_SUBLAYER0.providerData", unsafe.Offsetof(l.providerData), 32},
			{"FWPM_SUBLAYER0.weight", unsafe.Offsetof(l.weight), 40},
			{"FWP_VALUE0 size", unsafe.Sizeof(fwpValue0{}), 8},
		}
	}
	checks = append(checks,
		field{"FWPM_ACTION0 size", unsafe.Sizeof(fwpmAction0{}), 20},
		field{"FWP_V4_ADDR_AND_MASK size", unsafe.Sizeof(fwpV4AddrAndMask{}), 8},
		field{"FWP_V6_ADDR_AND_MASK size", unsafe.Sizeof(fwpV6AddrAndMask{}), 17},
	)
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s = %d, want %d", c.name, c.got, c.want)
		}
	}
}

func TestV4Mask(t *testing.T) {
	for prefix, want := range map[string]fwpV4AddrAndMask{
		"10.0.0.0/8":         {0x0a000000, 0xff000000},
		"172.16.0.0/12":      {0xac100000, 0xfff00000},
		"192.168.1.7/16":     {0xc0a80000, 0xffff0000},
		"255.255.255.255/32": {0xffffffff, 0xffffffff},
		"0.0.0.0/0":          {0, 0},
	} {
		if got := v4Mask(netip.MustParsePrefix(prefix)); got != want {
			t.Errorf("v4Mask(%s) = %#x/%#x, want %#x/%#x", prefix, got.addr, got.mask, want.addr, want.mask)
		}
	}
}

// sendTo reports whether a UDP datagram to address could be sent.
func sendTo(address string) error {
	conn, err := net.Dial("udp", address)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write([]byte("netro guard test"))
	return err
}

// The rules installed for real. While they are in force, every program on
// this machine except the test is cut off from public addresses for a
// moment (as if the tunnel were up), so the test only runs when asked to
// (NETRO_WFP_TEST=1), and it needs administrator rights.
func TestGuardBlocksAroundTheTunnel(t *testing.T) {
	if os.Getenv("NETRO_WFP_TEST") != "1" {
		t.Skip("set NETRO_WFP_TEST=1 to install the WFP rules (needs administrator)")
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs administrator rights")
	}
	const public = "192.0.2.1:9" // TEST-NET-1: routed out of the default gateway, answered by nobody
	if err := sendTo(public); err != nil {
		t.Skipf("no route to a public address to begin with: %v", err)
	}
	loopback, err := interfaceLUIDOf(t, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	// The "tunnel" is the loopback interface, and the test program is not
	// exempt (only some other program is): the public address is reached
	// around the tunnel and must be refused.
	other := filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
	g, err := installGuard(loopback, []string{other}, logx.New(10))
	if err != nil {
		t.Fatal(err)
	}
	blocked := sendTo(public)
	local := sendTo("192.168.255.254:9")
	loop := sendTo("127.0.0.1:9")
	if err := g.Close(); err != nil {
		t.Fatal(err)
	}
	if blocked == nil {
		t.Error("a public address was reached around the tunnel")
	}
	if local != nil {
		t.Errorf("the local network was blocked: %v", local)
	}
	if loop != nil {
		t.Errorf("loopback was blocked: %v", loop)
	}
	if err := sendTo(public); err != nil {
		t.Errorf("still blocked after Close: %v", err)
	}
}

// interfaceLUIDOf returns the LUID of the interface that holds addr.
func interfaceLUIDOf(t *testing.T, addr string) (uint64, error) {
	t.Helper()
	ifs, err := net.Interfaces()
	if err != nil {
		return 0, err
	}
	for _, ifc := range ifs {
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().String() == addr {
				return interfaceLUID(ifc.Name)
			}
		}
	}
	t.Skipf("no interface has %s", addr)
	return 0, nil
}
