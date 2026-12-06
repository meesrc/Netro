package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"netro/internal/xray"
)

// ParseLink reads one server from a link: socks5:// or http:// for a plain
// proxy, or a share link for the Xray core (see xray.LinkSchemes). The
// profile is validated; it has no ID.
func ParseLink(link string) (Profile, error) {
	link = strings.TrimSpace(link)
	scheme, _, found := strings.Cut(link, "://")
	if !found {
		return Profile{}, errors.New("not a link")
	}
	scheme = strings.ToLower(scheme)
	var p Profile
	switch {
	case slices.Contains(xray.LinkSchemes, scheme):
		p = Profile{Type: ProxyXray, Xray: link}
	case scheme == "socks5" || scheme == "socks5h" || scheme == "socks" || scheme == "http":
		u, err := url.Parse(link)
		if err != nil {
			return Profile{}, fmt.Errorf("the link cannot be read: %w", err)
		}
		p = Profile{Type: ProxySOCKS5, Host: u.Hostname(), Name: u.Fragment}
		if scheme == "http" {
			p.Type = ProxyHTTP
		}
		p.Port, _ = strconv.Atoi(u.Port())
		if u.User != nil {
			p.Username = u.User.Username()
			p.Password, _ = u.User.Password()
		}
	default:
		return Profile{}, fmt.Errorf("%s:// links are not supported", scheme)
	}
	if err := p.Validate(); err != nil {
		return Profile{}, err
	}
	return p, nil
}

// ParseServerList reads what a subscription address returns: share links,
// one per line, as they are or (the usual way) all of it in base64; a Clash
// configuration (YAML); a sing-box configuration (JSON); or a single Xray
// JSON configuration. Entries that cannot be used are left out and counted
// in skipped.
func ParseServerList(body []byte) (profiles []Profile, skipped int, err error) {
	text := strings.TrimSpace(strings.TrimPrefix(string(body), "\ufeff"))
	if text == "" {
		return nil, 0, errors.New("the subscription is empty")
	}
	if strings.HasPrefix(text, "{") {
		if outbounds := singBoxOutbounds(text); outbounds != nil {
			return profilesFrom("sing-box", outbounds, singBoxServer)
		}
		p := Profile{Type: ProxyXray, Xray: text}
		if err := p.Validate(); err != nil {
			return nil, 0, err
		}
		return []Profile{p}, 0, nil
	}
	if looksLikeClash(text) {
		return parseClash(text)
	}
	if !strings.Contains(text, "://") {
		packed := strings.Join(strings.Fields(text), "")
		for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			if plain, err := encoding.DecodeString(packed); err == nil {
				text = string(plain)
				break
			}
		}
	}
	if looksLikeClash(text) { // some providers pack that in base64 too
		return parseClash(text)
	}
	if !strings.Contains(text, "://") {
		return nil, 0, errors.New("the subscription is not in a format that can be read: a list of share links (often called the V2Ray or base64 format), a Clash configuration or a sing-box configuration")
	}
	var firstErr error
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		p, err := ParseLink(line)
		if err != nil {
			skipped++
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		profiles = append(profiles, p)
	}
	if len(profiles) == 0 {
		return nil, skipped, fmt.Errorf("none of the %d entries of the subscription can be used; the first: %w", skipped, firstErr)
	}
	return profiles, skipped, nil
}

// SameServer reports whether two profiles describe the same server, whatever
// they are called.
func SameServer(a, b Profile) bool {
	return a.Type == b.Type && a.Host == b.Host && a.Port == b.Port && a.Username == b.Username && a.Password == b.Password && a.Xray == b.Xray && slices.Equal(a.Chain, b.Chain)
}
