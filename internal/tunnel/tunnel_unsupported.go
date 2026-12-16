//go:build !(windows || linux || darwin)

package tunnel

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"netro/internal/dns"
	"netro/internal/logx"
	"netro/internal/outbound"
)

// Supported reports whether this build can create a TUN device.
const Supported = false

var errUnsupported = errors.New("TUN mode is not supported on this operating system")

type Monitor struct{}

func NewMonitor(*logx.Log) (*Monitor, error) { return nil, errUnsupported }
func (m *Monitor) Control() outbound.Control { return nil }
func (m *Monitor) Close()                    {}
func (m *Monitor) OnNetworkChange(func())    {}
func (m *Monitor) OnInterfaceChange(func())  {}

func Addresses() []netip.Prefix { return nil }

type Dialer interface {
	NeedsDomain() bool
	DialNamed(ctx context.Context, network, address, sniffed string) (net.Conn, error)
	UDPAllowed(source, destination netip.AddrPort, sniffed string) bool
	TCPDirect(source, destination netip.AddrPort) bool
	ListenPacketTo(ctx context.Context, destination netip.AddrPort, sniffed string) (outbound.PacketConn, error)
}

type Options struct {
	Monitor     *Monitor
	Dialer      Dialer
	Resolver    *dns.Resolver
	Log         *logx.Log
	MTU         int
	IPv6        bool
	StrictRoute bool
	Exempt      []string
	GuardState  string
}

func RecoverGuard(string, *logx.Log) {}

type Service struct{}

func Start(Options) (*Service, error) { return nil, errUnsupported }
func (s *Service) Name() string       { return "" }
func (s *Service) Close() error       { return nil }
