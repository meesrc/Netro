// Package config defines the persisted application configuration and its
// on-disk store. It is platform independent; the file lives in the portable
// data directory next to the executable (see DataDir).
package config

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"netro/internal/xray"
)

// ProxyType is the protocol spoken to the upstream proxy server.
type ProxyType string

const (
	ProxySOCKS5 ProxyType = "socks5"
	ProxyHTTP   ProxyType = "http"
	// ProxyXray is a server reached through the Xray core, which speaks the
	// protocols the app itself does not (VLESS, VMess, Trojan, ...).
	ProxyXray ProxyType = "xray"
	// ProxyChain is not a server of its own but several of the others in a
	// row: traffic goes to the first, from there to the second, and so on.
	ProxyChain ProxyType = "chain"
)

// Mode decides how traffic reaches the local core.
type Mode string

const (
	// ModeSystem points the OS system proxy at the local mixed port.
	ModeSystem Mode = "system"
	// ModeTun creates a TUN device and routes all traffic into it.
	ModeTun Mode = "tun"
)

// Profile is one upstream proxy server.
type Profile struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Type     ProxyType `json:"type"`
	Host     string    `json:"host"`
	Port     int       `json:"port"`
	Username string    `json:"username"`
	Password string    `json:"password"`
	// Xray describes a server of type "xray": a share link (see
	// xray.LinkSchemes) or Xray JSON. Host and Port are then filled in from
	// it, for display.
	Xray string `json:"xray,omitempty"`
	// Chain lists, for type "chain", the IDs of its servers in order.
	Chain []string `json:"chain,omitempty"`
	// Group is the heading the server is listed under: DefaultGroup unless
	// another was given. Servers of a subscription have none: they are
	// listed under the subscription.
	Group string `json:"group,omitempty"`
	// Sub is the ID of the subscription the server came from, if any.
	Sub string `json:"sub,omitempty"`
}

// DefaultGroup is the group of servers that were not given one.
const DefaultGroup = "Default"

// Subscription is an address that lists servers. Its servers are the
// profiles whose Sub is its ID; updating replaces them with the current list.
type Subscription struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	URL       string `json:"url"`
	UpdatedAt int64  `json:"updatedAt"` // Unix seconds of the last download
}

// TunSettings configures TUN mode.
type TunSettings struct {
	// DNS is the remote resolver queried through the proxy (DNS over TCP).
	DNS string `json:"dns"`
	// DirectDNS is the resolver queried without the proxy for names that the
	// rules connect directly (split DNS), such as mainland China sites.
	// Empty means the DNS servers configured in the operating system.
	DirectDNS string `json:"directDns"`
	// MTU of the TUN device.
	MTU int `json:"mtu"`
	// IPv6 sends IPv6 traffic through the proxy too. Without it IPv6 is
	// still captured, and refused, so that nothing goes around the proxy
	// over IPv6.
	IPv6 bool `json:"ipv6"`
	// StrictRoute prevents traffic (notably DNS on Windows) from leaking
	// around the TUN device.
	StrictRoute bool `json:"strictRoute"`
}

// Settings holds everything that is not a profile.
type Settings struct {
	MixedPort int  `json:"mixedPort"`
	AllowLAN  bool `json:"allowLan"`
	// AllowWAN opens a second port of the proxy, on WanHost:WanPort, for
	// clients from the internet. Everyone there must give ProxyUser and
	// ProxyPass (SOCKS5 or HTTP proxy authentication); the mixed port stays
	// as it is, so the system proxy is not asked for a password. It needs
	// Login to be enabled, so that the interface is not open either. The
	// username and password are never empty with it: Normalize makes them
	// up when they are.
	AllowWAN  bool   `json:"allowWan"`
	WanHost   string `json:"wanHost"` // an IP address of this machine; 0.0.0.0 is all of them
	WanPort   int    `json:"wanPort"`
	ProxyUser string `json:"proxyUser"`
	ProxyPass string `json:"proxyPass"`
	Mode      Mode   `json:"mode"`
	// RuleID selects the RuleSet that routes connections in both modes.
	RuleID string      `json:"ruleId"`
	Bypass []string    `json:"bypass"`
	Tun    TunSettings `json:"tun"`
	Theme  string      `json:"theme"`
	// Language of the interface, one of Languages; empty follows the system.
	Language string `json:"language"`
	// GeoAutoUpdate keeps the geoip / geosite data current in the
	// background. Off by default: the app then makes no requests of its own.
	GeoAutoUpdate bool `json:"geoAutoUpdate"`
	// GeoIPURL and GeoSiteURL replace where the geo data is downloaded
	// from: the APNIC delegation file and dlc.dat of domain-list-community,
	// or copies of them. Empty means the official address, falling back to
	// the built-in mirrors.
	GeoIPURL   string `json:"geoIpUrl"`
	GeoSiteURL string `json:"geoSiteUrl"`
	// XrayURL is where the Xray core is downloaded from: empty for the
	// latest release of the official project, or a release page of it (or
	// of a copy) to stay on one version. See xray.Source.
	XrayURL string `json:"xrayUrl"`
}

// Config is the root document written to disk.
type Config struct {
	Profiles []Profile `json:"profiles"`
	// Subscriptions are where some of the profiles come from.
	Subscriptions []Subscription `json:"subscriptions"`
	ActiveID      string         `json:"activeId"`
	RuleSets      []RuleSet      `json:"ruleSets"`
	Settings      Settings       `json:"settings"`
	Login         Login          `json:"login"`
}

// Login is what the interface asks for before it shows itself, when that is
// switched on. It guards the interface only: nothing is encrypted with it.
type Login struct {
	Enabled  bool   `json:"enabled"`
	Username string `json:"username"`
	// Salt and Hash are the password, as PBKDF2-SHA256 in hex. They stay in
	// the backend: the interface is told HasPassword instead.
	Salt        string `json:"salt,omitempty"`
	Hash        string `json:"hash,omitempty"`
	HasPassword bool   `json:"hasPassword,omitempty"`
}

// cut shortens s to at most n bytes, at a character's end.
func cut(s string, n int) string {
	for len(s) > n {
		_, size := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-size]
	}
	return s
}

// randomText returns n random letters and digits, without those that are
// mistaken for one another when read off a screen.
func randomText(n int) string {
	const alphabet = "abcdefghijkmnpqrstuvwxyz23456789"
	raw := make([]byte, n)
	_, _ = rand.Read(raw) // does not fail (crypto/rand)
	for i, b := range raw {
		raw[i] = alphabet[int(b)%len(alphabet)]
	}
	return string(raw)
}

// Languages are the languages the interface comes in: the ids of the
// dictionaries in frontend/js/lang, which tray.go has texts for as well.
var Languages = []string{"zh", "en", "ja", "ko", "ru", "fr", "de"}

// Default returns the configuration used on first launch.
func Default() Config {
	return Config{
		Profiles: []Profile{},
		RuleSets: DefaultRuleSets(),
		Settings: Settings{
			MixedPort: 7890,
			WanHost:   "0.0.0.0",
			WanPort:   7891,
			Mode:      ModeSystem,
			RuleID:    RuleBypassCN,
			Bypass:    DefaultBypass(),
			Tun: TunSettings{
				DNS:         "1.1.1.1",
				MTU:         9000,
				StrictRoute: true,
			},
			Theme: "auto",
		},
	}
}

// DefaultBypass lists destinations that should not use the system proxy.
func DefaultBypass() []string {
	return []string{
		"localhost", "127.0.0.0/8", "::1",
		"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
	}
}

// Normalize fills zero values with defaults so that older config files keep
// working after new fields are added.
func (c *Config) Normalize() {
	def := Default()
	c.Login.HasPassword = false
	if c.Login.Username == "" || c.Login.Hash == "" || c.Login.Salt == "" {
		c.Login.Enabled = false // nothing to sign in with: do not lock the owner out
	}
	if !c.Login.Enabled {
		c.Settings.AllowWAN = false // not open to the internet with an interface anybody can open
	}
	c.Settings.WanHost = strings.TrimSpace(c.Settings.WanHost)
	if _, err := netip.ParseAddr(c.Settings.WanHost); err != nil {
		c.Settings.WanHost = def.Settings.WanHost
	}
	if c.Settings.WanPort <= 0 || c.Settings.WanPort > 65535 {
		c.Settings.WanPort = def.Settings.WanPort
	}
	// What both ways of signing in to the proxy can carry: HTTP parts the
	// two at the first colon, SOCKS5 has one byte for the length of each.
	c.Settings.ProxyUser = cut(strings.TrimSpace(strings.ReplaceAll(c.Settings.ProxyUser, ":", "")), 255)
	c.Settings.ProxyPass = cut(c.Settings.ProxyPass, 255)
	if c.Settings.AllowWAN {
		if c.Settings.ProxyUser == "" {
			c.Settings.ProxyUser = randomText(8)
		}
		if c.Settings.ProxyPass == "" {
			c.Settings.ProxyPass = randomText(16)
		}
	}
	if c.Profiles == nil {
		c.Profiles = []Profile{}
	}
	if c.Subscriptions == nil {
		c.Subscriptions = []Subscription{}
	}
	// A server whose subscription is gone stays, as one added by hand.
	for i := range c.Profiles {
		p := &c.Profiles[i]
		if p.Sub != "" && c.FindSubscription(p.Sub) == nil {
			p.Sub = ""
		}
		if p.Group = strings.TrimSpace(p.Group); p.Sub != "" {
			p.Group = ""
		} else if p.Group == "" {
			p.Group = DefaultGroup // also servers saved before there were groups
		}
	}
	s := &c.Settings
	if s.MixedPort <= 0 || s.MixedPort > 65535 {
		s.MixedPort = def.Settings.MixedPort
	}
	switch s.Mode {
	case ModeSystem, ModeTun:
	default:
		// Includes "manual" from older versions, which no longer exists.
		s.Mode = def.Settings.Mode
	}
	c.normalizeRuleSets()
	if s.Bypass == nil {
		s.Bypass = def.Settings.Bypass
	}
	// Not the local port again: nothing could listen on both.
	if s.WanPort == s.MixedPort {
		s.WanPort = s.MixedPort%65535 + 1
	}
	if s.Tun.DNS = strings.TrimSpace(s.Tun.DNS); s.Tun.DNS == "" {
		s.Tun.DNS = def.Settings.Tun.DNS
	}
	s.Tun.DirectDNS = strings.TrimSpace(s.Tun.DirectDNS)
	s.GeoIPURL = strings.TrimSpace(s.GeoIPURL)
	s.GeoSiteURL = strings.TrimSpace(s.GeoSiteURL)
	s.XrayURL = strings.TrimSpace(s.XrayURL)
	if _, err := xray.Source(s.XrayURL); err != nil && xray.Supported() {
		s.XrayURL = ""
	}
	if s.Tun.MTU < 1280 || s.Tun.MTU > 65535 {
		s.Tun.MTU = def.Settings.Tun.MTU
	}
	switch s.Theme {
	case "auto", "light", "dark":
	default:
		s.Theme = def.Settings.Theme
	}
	if s.Language != "" && !slices.Contains(Languages, s.Language) {
		s.Language = ""
	}
	if c.ActiveID != "" && c.Find(c.ActiveID) == nil {
		c.ActiveID = ""
	}
}

// Find returns the profile with the given id, or nil.
func (c *Config) Find(id string) *Profile {
	for i := range c.Profiles {
		if c.Profiles[i].ID == id {
			return &c.Profiles[i]
		}
	}
	return nil
}

// FindSubscription returns the subscription with the given id, or nil.
func (c *Config) FindSubscription(id string) *Subscription {
	for i := range c.Subscriptions {
		if c.Subscriptions[i].ID == id {
			return &c.Subscriptions[i]
		}
	}
	return nil
}

// Validate reports the first problem that would prevent using the profile.
func (p *Profile) Validate() error {
	p.Name = strings.TrimSpace(p.Name)
	if p.Group = strings.TrimSpace(p.Group); p.Group == "" && p.Sub == "" {
		p.Group = DefaultGroup
	}
	p.Host = strings.TrimSpace(p.Host)
	if p.Type == ProxyChain {
		p.Host, p.Port, p.Username, p.Password, p.Xray = "", 0, "", "", ""
		if len(p.Chain) < 2 {
			return errors.New("a node chain needs at least two servers")
		}
		for i, id := range p.Chain {
			if id == "" || slices.Contains(p.Chain[:i], id) {
				return errors.New("a node chain cannot hold the same server twice")
			}
		}
		if p.Name == "" {
			p.Name = "Chain"
		}
		return nil
	}
	p.Chain = nil
	if p.Type == ProxyXray {
		outline, err := xray.Parse(p.Xray)
		if err != nil {
			return err
		}
		p.Xray = strings.TrimSpace(p.Xray)
		p.Host, p.Port, p.Username, p.Password = outline.Host, outline.Port, "", ""
		if p.Name == "" {
			p.Name = outline.Name
		}
		if p.Name == "" {
			p.Name = fmt.Sprintf("%s:%d", p.Host, p.Port)
		}
		return nil
	}
	p.Xray = ""
	if p.Type != ProxySOCKS5 && p.Type != ProxyHTTP {
		return fmt.Errorf("unsupported proxy type %q", p.Type)
	}
	if p.Host == "" {
		return errors.New("host is required")
	}
	if p.Port <= 0 || p.Port > 65535 {
		return errors.New("port must be between 1 and 65535")
	}
	if p.Name == "" {
		p.Name = fmt.Sprintf("%s:%d", p.Host, p.Port)
	}
	return nil
}

// Store loads and saves a Config as JSON. It is safe for concurrent use.
type Store struct {
	mu   sync.Mutex
	path string
	// unread: the file exists but Load could not read it.
	unread bool
}

// DataDir returns the "data" directory next to the running executable. Netro
// is portable: everything it writes lives there, so copying the program
// folder moves the whole installation and deleting it leaves nothing behind.
//
// The executable path is resolved through symlinks so that a launcher link
// (for example /usr/local/bin/netro -> /opt/netro/netro) still finds the data
// beside the real binary. On macOS this is inside the app bundle
// (Netro.app/Contents/MacOS/data).
func DataDir() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("locate executable: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	return filepath.Join(filepath.Dir(exe), "data"), nil
}

// NewStore returns a store that keeps config.json in DataDir.
func NewStore() (*Store, error) {
	dir, err := DataDir()
	if err != nil {
		return nil, err
	}
	return NewStoreAt(filepath.Join(dir, "config.json")), nil
}

// NewStoreAt returns a store that uses an explicit file path.
func NewStoreAt(path string) *Store { return &Store{path: path} }

// Path returns the config file location.
func (s *Store) Path() string { return s.path }

// Load reads the config. A missing file yields the defaults.
func (s *Store) Load() (Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg := Default()
	data, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return cfg, nil
	}
	if err != nil {
		// The file is there but cannot be read right now. Whatever is in it
		// must not be lost to the next Save.
		s.unread = true
		return cfg, err
	}
	// Lists are decoded on their own, not on top of the defaults: decoding
	// into a slice that already has elements leaves in them whatever the
	// file does not mention.
	cfg.Profiles, cfg.Subscriptions, cfg.RuleSets = nil, nil, nil
	if err := json.Unmarshal(data, &cfg); err != nil {
		kept := s.setAside()
		if kept != "" {
			return Default(), fmt.Errorf("parse %s: %w (the file was kept as %s)", s.path, err, filepath.Base(kept))
		}
		return Default(), fmt.Errorf("parse %s: %w", s.path, err)
	}
	cfg.Normalize()
	return cfg, nil
}

// setAside renames a config file that could not be used, so that saving the
// defaults does not destroy servers and passwords that may still be
// recoverable from it by hand. It returns the new path, or "".
func (s *Store) setAside() string {
	kept := s.path + ".bad-" + time.Now().Format("20060102-150405")
	if os.Rename(s.path, kept) != nil {
		return ""
	}
	return kept
}

// Save writes the config atomically (temp file + rename). The file holds
// proxy credentials, so it is only readable by the current user.
func (s *Store) Save(cfg Config) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		// Typical cause: the program sits in a read-only location such as
		// "Program Files" or /usr/bin. Say so instead of a bare OS error.
		return fmt.Errorf("the data folder is not writable (move Netro to a folder you own): %w", err)
	}
	if s.unread {
		s.setAside()
		s.unread = false
	}
	// Written out completely, down to the disk, before it takes the place of
	// the old file: a power cut must leave one of the two, not half of one.
	tmp := s.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, s.path)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}
