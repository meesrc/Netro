//go:build windows

package tunnel

// Windows follows the strong host model: a packet whose source address
// belongs to an interface leaves through that interface, whatever the
// routing table says. A program that binds its socket to the address of
// the physical adapter therefore goes around the TUN device. Browsers do
// exactly that for WebRTC: they open a socket on every adapter's address
// and ask a STUN server from each, which tells the page the real address.
//
// The guard closes that path with Windows Filtering Platform rules: no
// program may open a connection (TCP, or the first UDP packet to a host)
// to a public address over any interface but the TUN device. Netro itself
// and the programs it runs (the Xray core) are exempt, as are loopback,
// the local network, multicast and broadcast, and DHCP. Only outgoing
// connections are filtered, so servers on this machine (remote desktop
// among them) keep working.
//
// The rules live in a dynamic WFP session: Windows deletes them when the
// session is closed, and also when Netro exits or crashes, so nothing of
// them can outlive the program.
//
// Types, constants and GUIDs follow fwpmtypes.h / fwpmu.h, checked against
// the WireGuard for Windows firewall package (MIT).

import (
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"netro/internal/logx"
)

type fwpmDisplayData0 struct {
	name        *uint16
	description *uint16
}

type fwpmSession0 struct {
	sessionKey           windows.GUID
	displayData          fwpmDisplayData0
	flags                uint32
	txnWaitTimeoutInMSec uint32
	processID            uint32
	sid                  *windows.SID
	username             *uint16
	kernelMode           int32
}

type fwpByteBlob struct {
	size uint32
	data *uint8
}

type fwpmSublayer0 struct {
	subLayerKey  windows.GUID
	displayData  fwpmDisplayData0
	flags        uint32
	providerKey  *windows.GUID
	providerData fwpByteBlob
	weight       uint16
}

// fwpValue0 is FWP_VALUE0 and FWP_CONDITION_VALUE0: a type and a union
// that holds small integers in place and everything else by pointer.
type fwpValue0 struct {
	typ   uint32
	value uintptr
}

type fwpmFilterCondition0 struct {
	fieldKey  windows.GUID
	matchType uint32
	value     fwpValue0
}

type fwpmAction0 struct {
	typ        uint32
	filterType windows.GUID
}

type fwpV4AddrAndMask struct {
	addr uint32 // host byte order
	mask uint32
}

type fwpV6AddrAndMask struct {
	addr         [16]byte
	prefixLength uint8
}

const (
	fwpmSessionFlagDynamic = 0x1
	rpcCAuthnWinNT         = 10

	fwpUint8       = 1
	fwpUint16      = 2
	fwpUint32      = 3
	fwpUint64      = 4
	fwpByteBlobTyp = 12
	fwpV4AddrMask  = 0x100
	fwpV6AddrMask  = 0x101

	fwpMatchEqual       = 0
	fwpMatchFlagsAllSet = 6

	fwpActionBlock  = 0x1 | 0x1000
	fwpActionPermit = 0x2 | 0x1000

	fwpConditionFlagIsLoopback = 0x1
	ipprotoUDP                 = 17
)

var (
	// FWPM_LAYER_ALE_AUTH_CONNECT_V4: c38d57d1-05a7-4c33-904f-7fbceee60e82
	layerConnectV4 = windows.GUID{Data1: 0xc38d57d1, Data2: 0x05a7, Data3: 0x4c33, Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82}}
	// FWPM_LAYER_ALE_AUTH_CONNECT_V6: 4a72393b-319f-44bc-84c3-ba54dcb3b6b4
	layerConnectV6 = windows.GUID{Data1: 0x4a72393b, Data2: 0x319f, Data3: 0x44bc, Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4}}
	// FWPM_CONDITION_ALE_APP_ID: d78e1e87-8644-4ea5-9437-d809ecefc971
	conditionAppID = windows.GUID{Data1: 0xd78e1e87, Data2: 0x8644, Data3: 0x4ea5, Data4: [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71}}
	// FWPM_CONDITION_IP_LOCAL_INTERFACE: 4cd62a49-59c3-4969-b7f3-bda5d32890a4
	conditionLocalInterface = windows.GUID{Data1: 0x4cd62a49, Data2: 0x59c3, Data3: 0x4969, Data4: [8]byte{0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4}}
	// FWPM_CONDITION_IP_REMOTE_ADDRESS: b235ae9a-1d64-49b8-a44c-5ff3d9095045
	conditionRemoteAddress = windows.GUID{Data1: 0xb235ae9a, Data2: 0x1d64, Data3: 0x49b8, Data4: [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45}}
	// FWPM_CONDITION_IP_PROTOCOL: 3971ef2b-623e-4f9a-8cb1-6e79b806b9a7
	conditionProtocol = windows.GUID{Data1: 0x3971ef2b, Data2: 0x623e, Data3: 0x4f9a, Data4: [8]byte{0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7}}
	// FWPM_CONDITION_IP_REMOTE_PORT: c35a604d-d22b-4e1a-91b4-68f674ee674b
	conditionRemotePort = windows.GUID{Data1: 0xc35a604d, Data2: 0xd22b, Data3: 0x4e1a, Data4: [8]byte{0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b}}
	// FWPM_CONDITION_FLAGS: 632ce23b-5167-435c-86d7-e903684aa80c
	conditionFlags = windows.GUID{Data1: 0x632ce23b, Data2: 0x5167, Data3: 0x435c, Data4: [8]byte{0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c}}
)

var (
	modfwpuclnt                   = windows.NewLazySystemDLL("fwpuclnt.dll")
	procFwpmEngineOpen0           = modfwpuclnt.NewProc("FwpmEngineOpen0")
	procFwpmEngineClose0          = modfwpuclnt.NewProc("FwpmEngineClose0")
	procFwpmTransactionBegin0     = modfwpuclnt.NewProc("FwpmTransactionBegin0")
	procFwpmTransactionCommit0    = modfwpuclnt.NewProc("FwpmTransactionCommit0")
	procFwpmTransactionAbort0     = modfwpuclnt.NewProc("FwpmTransactionAbort0")
	procFwpmSubLayerAdd0          = modfwpuclnt.NewProc("FwpmSubLayerAdd0")
	procFwpmFilterAdd0            = modfwpuclnt.NewProc("FwpmFilterAdd0")
	procFwpmGetAppIdFromFileName0 = modfwpuclnt.NewProc("FwpmGetAppIdFromFileName0")
	procFwpmFreeMemory0           = modfwpuclnt.NewProc("FwpmFreeMemory0")
)

// fwpCall calls a WFP function. They return their error code instead of
// setting the thread's last error.
func fwpCall(proc *windows.LazyProc, args ...uintptr) error {
	if err := proc.Find(); err != nil {
		return err
	}
	r, _, _ := syscall.SyscallN(proc.Addr(), args...)
	if r != 0 {
		return fmt.Errorf("%s: %w", proc.Name, syscall.Errno(r))
	}
	return nil
}

// Ranges that stay on the local network (or this machine) and so reveal
// nothing to the internet. Traffic to them may use any interface.
var (
	localPrefixes4 = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("169.254.0.0/16"), // link-local
		netip.MustParsePrefix("100.64.0.0/10"),  // carrier-grade NAT, the ISP's side
		netip.MustParsePrefix("224.0.0.0/4"),    // multicast
		netip.MustParsePrefix("255.255.255.255/32"),
	}
	localPrefixes6 = []netip.Prefix{
		netip.MustParsePrefix("fe80::/10"), // link-local
		netip.MustParsePrefix("fc00::/7"),  // unique local
		netip.MustParsePrefix("ff00::/8"),  // multicast (neighbour discovery, DHCPv6)
	}
)

// guard is an installed set of WFP rules; see the top of this file.
type guard struct {
	session uintptr
}

// startGuard installs the rules for the TUN device named ifName. Programs
// at the paths in exempt may go around it, like Netro itself.
func startGuard(ifName string, exempt []string, log *logx.Log) (*guard, error) {
	luid, err := interfaceLUID(ifName)
	if err != nil {
		return nil, err
	}
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	g, err := installGuard(luid, append([]string{self}, exempt...), log)
	if err != nil {
		return nil, fmt.Errorf("block traffic around the tunnel: %w", err)
	}
	return g, nil
}

// interfaceLUID returns the locally unique identifier of an interface.
func interfaceLUID(name string) (uint64, error) {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return 0, fmt.Errorf("find interface %s: %w", name, err)
	}
	row := windows.MibIfRow2{InterfaceIndex: uint32(ifc.Index)}
	if err := windows.GetIfEntry2Ex(windows.MibIfEntryNormalWithoutStatistics, &row); err != nil {
		return 0, fmt.Errorf("query interface %s: %w", name, err)
	}
	return row.InterfaceLuid, nil
}

// installGuard opens a dynamic session and adds the rules in one
// transaction: either all of them are in force or none.
func installGuard(tunLUID uint64, exempt []string, log *logx.Log) (*guard, error) {
	name, _ := windows.UTF16PtrFromString("Netro")
	session := fwpmSession0{
		displayData:          fwpmDisplayData0{name: name, description: name},
		flags:                fwpmSessionFlagDynamic,
		txnWaitTimeoutInMSec: windows.INFINITE,
	}
	var handle uintptr
	err := fwpCall(procFwpmEngineOpen0, 0, rpcCAuthnWinNT, 0, uintptr(unsafe.Pointer(&session)), uintptr(unsafe.Pointer(&handle)))
	runtime.KeepAlive(name)
	if err != nil {
		return nil, err
	}
	g := &guard{session: handle}
	if err := fwpCall(procFwpmTransactionBegin0, handle, 0); err != nil {
		g.Close()
		return nil, err
	}
	if err := g.addRules(tunLUID, exempt, log); err != nil {
		_ = fwpCall(procFwpmTransactionAbort0, handle)
		g.Close()
		return nil, err
	}
	if err := fwpCall(procFwpmTransactionCommit0, handle); err != nil {
		_ = fwpCall(procFwpmTransactionAbort0, handle)
		g.Close()
		return nil, err
	}
	return g, nil
}

// Close removes the rules.
func (g *guard) Close() error {
	if g == nil || g.session == 0 {
		return nil
	}
	err := fwpCall(procFwpmEngineClose0, g.session)
	g.session = 0
	return err
}

// Filter weights inside our sublayer: the highest matching filter decides.
const (
	weightExempt    = 15
	weightTunnel    = 14
	weightLoopback  = 13
	weightLocalNets = 12
	weightBlock     = 0
)

func (g *guard) addRules(tunLUID uint64, exempt []string, log *logx.Log) error {
	sublayerKey, err := windows.GenerateGUID()
	if err != nil {
		return err
	}
	name, _ := windows.UTF16PtrFromString("Netro: block traffic around the tunnel")
	sublayer := fwpmSublayer0{
		subLayerKey: sublayerKey,
		displayData: fwpmDisplayData0{name: name, description: name},
		weight:      math.MaxUint16 - 1,
	}
	err = fwpCall(procFwpmSubLayerAdd0, g.session, uintptr(unsafe.Pointer(&sublayer)), 0)
	runtime.KeepAlive(name)
	if err != nil {
		return err
	}
	add := func(name string, weight uint8, action uint32, conds []fwpmFilterCondition0, keep ...any) error {
		for _, layer := range []windows.GUID{layerConnectV4, layerConnectV6} {
			if err := g.addFilter(sublayerKey, layer, name, weight, action, conds, keep...); err != nil {
				return err
			}
		}
		return nil
	}

	// Netro and the programs it runs.
	for _, path := range exempt {
		blob, err := appID(path)
		if err != nil {
			if path == exempt[0] {
				return err // Netro itself must stay out of it
			}
			log.Warnf("tun: cannot exempt %s from the leak guard: %v", path, err)
			continue
		}
		conds := []fwpmFilterCondition0{{
			fieldKey:  conditionAppID,
			matchType: fwpMatchEqual,
			value:     fwpValue0{typ: fwpByteBlobTyp, value: uintptr(unsafe.Pointer(blob))},
		}}
		err = add("Netro: permit "+path, weightExempt, fwpActionPermit, conds)
		_ = fwpCall(procFwpmFreeMemory0, uintptr(unsafe.Pointer(&blob)))
		if err != nil {
			return err
		}
	}

	// Whatever goes through the TUN device.
	luid := tunLUID
	if err := add("Netro: permit the tunnel", weightTunnel, fwpActionPermit, []fwpmFilterCondition0{{
		fieldKey:  conditionLocalInterface,
		matchType: fwpMatchEqual,
		value:     fwpValue0{typ: fwpUint64, value: uintptr(unsafe.Pointer(&luid))},
	}}, &luid); err != nil {
		return err
	}

	if err := add("Netro: permit loopback", weightLoopback, fwpActionPermit, []fwpmFilterCondition0{{
		fieldKey:  conditionFlags,
		matchType: fwpMatchFlagsAllSet,
		value:     fwpValue0{typ: fwpUint32, value: fwpConditionFlagIsLoopback},
	}}); err != nil {
		return err
	}

	// The local network. Conditions on the same field are alternatives.
	var v4 []fwpV4AddrAndMask
	for _, p := range localPrefixes4 {
		v4 = append(v4, v4Mask(p))
	}
	var conds4 []fwpmFilterCondition0
	for i := range v4 {
		conds4 = append(conds4, fwpmFilterCondition0{
			fieldKey:  conditionRemoteAddress,
			matchType: fwpMatchEqual,
			value:     fwpValue0{typ: fwpV4AddrMask, value: uintptr(unsafe.Pointer(&v4[i]))},
		})
	}
	if err := g.addFilter(sublayerKey, layerConnectV4, "Netro: permit the local network", weightLocalNets, fwpActionPermit, conds4, v4); err != nil {
		return err
	}
	var v6 []fwpV6AddrAndMask
	for _, p := range localPrefixes6 {
		v6 = append(v6, fwpV6AddrAndMask{addr: p.Addr().As16(), prefixLength: uint8(p.Bits())})
	}
	var conds6 []fwpmFilterCondition0
	for i := range v6 {
		conds6 = append(conds6, fwpmFilterCondition0{
			fieldKey:  conditionRemoteAddress,
			matchType: fwpMatchEqual,
			value:     fwpValue0{typ: fwpV6AddrMask, value: uintptr(unsafe.Pointer(&v6[i]))},
		})
	}
	if err := g.addFilter(sublayerKey, layerConnectV6, "Netro: permit the local network", weightLocalNets, fwpActionPermit, conds6, v6); err != nil {
		return err
	}

	// DHCP renewals go to the server's own address, which need not be a
	// private one.
	if err := g.addFilter(sublayerKey, layerConnectV4, "Netro: permit DHCP", weightLocalNets, fwpActionPermit, []fwpmFilterCondition0{
		{fieldKey: conditionProtocol, matchType: fwpMatchEqual, value: fwpValue0{typ: fwpUint8, value: ipprotoUDP}},
		{fieldKey: conditionRemotePort, matchType: fwpMatchEqual, value: fwpValue0{typ: fwpUint16, value: 67}},
	}); err != nil {
		return err
	}

	// Everything else.
	return add("Netro: block traffic around the tunnel", weightBlock, fwpActionBlock, nil)
}

// addFilter adds one filter. keep holds what the conditions point to, so
// that it stays alive until the call has copied it.
func (g *guard) addFilter(sublayer, layer windows.GUID, name string, weight uint8, action uint32, conds []fwpmFilterCondition0, keep ...any) error {
	display, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	filter := fwpmFilter0{
		displayData: fwpmDisplayData0{name: display, description: display},
		layerKey:    layer,
		subLayerKey: sublayer,
		weight:      fwpValue0{typ: fwpUint8, value: uintptr(weight)},
		action:      fwpmAction0{typ: action},
	}
	if len(conds) > 0 {
		filter.numFilterConditions = uint32(len(conds))
		filter.filterCondition = &conds[0]
	}
	var id uint64
	err = fwpCall(procFwpmFilterAdd0, g.session, uintptr(unsafe.Pointer(&filter)), 0, uintptr(unsafe.Pointer(&id)))
	runtime.KeepAlive(display)
	runtime.KeepAlive(conds)
	runtime.KeepAlive(keep)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

// appID returns the WFP application identifier of the program at path. It
// is allocated by WFP and freed with FwpmFreeMemory0.
func appID(path string) (*fwpByteBlob, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	var blob *fwpByteBlob
	err = fwpCall(procFwpmGetAppIdFromFileName0, uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&blob)))
	runtime.KeepAlive(p)
	if err != nil {
		return nil, err
	}
	return blob, nil
}

// v4Mask converts an IPv4 prefix to WFP's form (host byte order).
func v4Mask(p netip.Prefix) fwpV4AddrAndMask {
	a := p.Masked().Addr().As4()
	return fwpV4AddrAndMask{
		addr: binary.BigEndian.Uint32(a[:]),
		mask: ^uint32(0) << (32 - p.Bits()),
	}
}
