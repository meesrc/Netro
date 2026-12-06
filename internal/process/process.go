// Package process finds out which local program a connection belongs to, so
// that routing rules can be written per application, and lists the programs
// in a directory so that such rules do not have to be typed by hand.
//
// How the owner of a socket is found differs per system (find_*.go); what a
// program file looks like does too (scan_*.go). Everything else is shared.
package process

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Info identifies a program. The zero value means "unknown".
type Info struct {
	Name string // file name of the executable, e.g. "chrome.exe"
	Path string // its full path
}

// ErrNotFound is returned when no local socket matches: the connection came
// from another machine, the program has already exited, or it belongs to
// another user and this process may not look.
var ErrNotFound = errors.New("no process owns this connection")

// Find returns the program that owns the local socket a connection was made
// from. network is "tcp" or "udp"; source is the address the connection
// comes from, as this app sees it.
func Find(network string, source netip.AddrPort) (Info, error) {
	// The systems' tables list plain addresses: no IPv4-in-IPv6 form and no
	// zone ("fe80::1%eth0").
	source = netip.AddrPortFrom(source.Addr().Unmap().WithZone(""), source.Port())
	path, err := find(network, source)
	if err != nil {
		return Info{}, err
	}
	if path == "" {
		return Info{}, ErrNotFound
	}
	return Info{Name: filepath.Base(path), Path: path}, nil
}

// Rules compare names and paths without regard to case, and treat both kinds
// of slash alike. That is how Windows behaves, and on the other systems it
// costs nothing but the ability to tell "App" from "app".

// NormalizeName prepares a program name for comparison.
func NormalizeName(name string) string { return strings.ToLower(strings.TrimSpace(name)) }

// NormalizePath prepares a program path for comparison.
func NormalizePath(path string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(path)), `\`, "/")
}

// Source says where a connection handled by this app came from.
type Source struct {
	Network string // "tcp" or "udp"
	Addr    netip.AddrPort
}

type sourceKey struct{}

// WithSource records the origin of the connection being handled, for the
// routing layer to look its program up.
func WithSource(ctx context.Context, network string, addr netip.AddrPort) context.Context {
	if !addr.IsValid() {
		return ctx
	}
	return context.WithValue(ctx, sourceKey{}, Source{Network: network, Addr: addr})
}

// SourceFrom returns what WithSource recorded.
func SourceFrom(ctx context.Context) (Source, bool) {
	s, ok := ctx.Value(sourceKey{}).(Source)
	return s, ok
}

// Finder is Find with a short memory. One connection is asked about more
// than once (a UDP flow when it is judged and again when it is opened), and
// a program opening many connections reuses source ports within moments
// only for itself.
type Finder struct {
	mu      sync.Mutex
	entries map[Source]cached
	find    func(network string, source netip.AddrPort) (Info, error)
}

type cached struct {
	info    Info
	expires time.Time
}

const (
	cacheHit   = 3 * time.Second
	cacheMiss  = time.Second
	cacheLimit = 4096
)

// NewFinder returns a Finder backed by Find.
func NewFinder() *Finder { return &Finder{entries: map[Source]cached{}, find: Find} }

// Lookup returns the program behind a connection, or the zero Info.
func (f *Finder) Lookup(network string, source netip.AddrPort) Info {
	key := Source{Network: network, Addr: source}
	now := time.Now()
	f.mu.Lock()
	if c, ok := f.entries[key]; ok && now.Before(c.expires) {
		f.mu.Unlock()
		return c.info
	}
	f.mu.Unlock()

	info, err := f.find(network, source)
	ttl := cacheHit
	if err != nil {
		info, ttl = Info{}, cacheMiss
	}

	f.mu.Lock()
	if len(f.entries) >= cacheLimit {
		for k, c := range f.entries {
			if now.After(c.expires) {
				delete(f.entries, k)
			}
		}
		if len(f.entries) >= cacheLimit {
			clear(f.entries)
		}
	}
	f.entries[key] = cached{info: info, expires: now.Add(ttl)}
	f.mu.Unlock()
	return info
}
