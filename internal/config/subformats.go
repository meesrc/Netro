package config

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Subscriptions also come as a Clash configuration (YAML with "proxies") or
// a sing-box one (JSON with "outbounds"). Each server in them is rewritten as
// the share link that says the same, and from there goes the way every link
// goes (ParseLink): what a link cannot say, or the Xray core cannot do, is
// left out and counted, as with a list of links. Only the servers are read:
// the groups, rules and DNS settings of such a file are the other program's.

// errNotProxy marks an entry that is no server at all (a group, "direct"):
// left out without being counted.
var errNotProxy = errors.New("not a server")

// node gives access to an entry of either format, whatever the decoder made
// of its values (YAML and JSON disagree about numbers).
type node map[string]any

func (n node) text(keys ...string) string {
	for _, key := range keys {
		switch v := n[key].(type) {
		case string:
			if v != "" {
				return v
			}
		case int:
			return strconv.Itoa(v)
		case int64:
			return strconv.FormatInt(v, 10)
		case uint64:
			return strconv.FormatUint(v, 10)
		case float64:
			return strconv.FormatFloat(v, 'f', -1, 64)
		}
	}
	return ""
}

func (n node) number(keys ...string) int {
	v, _ := strconv.Atoi(n.text(keys...))
	return v
}

func (n node) flag(keys ...string) bool {
	for _, key := range keys {
		switch v := n[key].(type) {
		case bool:
			if v {
				return true
			}
		case string:
			if v == "true" || v == "1" {
				return true
			}
		}
	}
	return false
}

func (n node) child(key string) node {
	switch v := n[key].(type) {
	case map[string]any:
		return v
	case node:
		return v
	}
	return nil
}

// list returns a value that may be written as one string, as text with
// commas, or as a list, joined with commas.
func (n node) list(keys ...string) string {
	for _, key := range keys {
		switch v := n[key].(type) {
		case []any:
			parts := make([]string, 0, len(v))
			for _, item := range v {
				if s := (node{"v": item}).text("v"); s != "" {
					parts = append(parts, s)
				}
			}
			if len(parts) > 0 {
				return strings.Join(parts, ",")
			}
		default:
			if s := n.text(key); s != "" {
				return s
			}
		}
	}
	return ""
}

// first is list's first element: a header that could be several is one here.
func (n node) first(keys ...string) string {
	head, _, _ := strings.Cut(n.list(keys...), ",")
	return head
}

// header finds a header whatever the case of its name.
func (n node) header(name string) string {
	for key := range n {
		if strings.EqualFold(key, name) {
			return n.first(key)
		}
	}
	return ""
}

// server is what the two formats have in common once read.
type server struct {
	kind, name, host string
	port             int
	secret           string // the id or password
	username         string // socks5, http
	method           string // shadowsocks; the cipher of vmess
	alterID          int
	query            url.Values // the rest, as a link names it
}

func (s server) link() (string, error) {
	if s.host == "" || s.port < 1 || s.port > 65535 {
		return "", errors.New("no server address or port")
	}
	address := net.JoinHostPort(s.host, strconv.Itoa(s.port))
	q := url.Values{}
	for key, values := range s.query {
		if len(values) > 0 && values[0] != "" {
			q.Set(key, values[0])
		}
	}
	u := url.URL{Host: address, Fragment: s.name, RawQuery: q.Encode()}
	switch s.kind {
	case "vless", "trojan", "hysteria2":
		if s.secret == "" {
			return "", errors.New("no id or password")
		}
		u.Scheme, u.User = s.kind, url.User(s.secret)
	case "wireguard":
		if s.secret == "" {
			return "", errors.New("no private key")
		}
		u.Scheme, u.User = "wireguard", url.User(s.secret)
	case "vmess":
		if s.secret == "" {
			return "", errors.New("no id")
		}
		// The form every client exports: base64 of a JSON description.
		v := map[string]any{
			"v": "2", "ps": s.name, "add": s.host, "port": strconv.Itoa(s.port), "id": s.secret, "aid": strconv.Itoa(s.alterID),
			"scy": s.method, "net": q.Get("type"), "type": q.Get("headerType"), "host": q.Get("host"), "path": q.Get("path"),
			"tls": q.Get("security"), "sni": q.Get("sni"), "fp": q.Get("fp"), "alpn": q.Get("alpn"),
		}
		if q.Get("type") == "grpc" {
			v["path"], v["host"], v["type"] = q.Get("serviceName"), q.Get("authority"), q.Get("mode")
		}
		if q.Get("security") != "tls" {
			if q.Get("security") != "" && q.Get("security") != "none" {
				return "", fmt.Errorf("vmess with %q security cannot be written as a link", q.Get("security"))
			}
			v["tls"] = ""
		}
		if q.Get("allowInsecure") == "1" {
			v["allowInsecure"] = "1"
		}
		data, err := json.Marshal(v)
		if err != nil {
			return "", err
		}
		return "vmess://" + base64.StdEncoding.EncodeToString(data), nil
	case "ss":
		if s.method == "" || s.secret == "" {
			return "", errors.New("no method or password")
		}
		return "ss://" + base64.RawURLEncoding.EncodeToString([]byte(s.method+":"+s.secret)) + "@" + address + "#" + url.PathEscape(s.name), nil
	case "socks5", "http":
		u.Scheme, u.RawQuery = s.kind, ""
		if s.username != "" || s.secret != "" {
			u.User = url.UserPassword(s.username, s.secret)
		}
	default:
		return "", fmt.Errorf("%s servers cannot be used: the Xray core does not speak that protocol", s.kind)
	}
	return u.String(), nil
}

// profilesFrom turns the entries of a file into profiles, reading each with
// read. Entries that are no servers are passed over; those that cannot be
// used are counted, and the first reason is kept for the error.
func profilesFrom(format string, entries []any, read func(node) (server, error)) ([]Profile, int, error) {
	var (
		profiles []Profile
		skipped  int
		firstErr error
	)
	for _, entry := range entries {
		n, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		s, err := read(n)
		if errors.Is(err, errNotProxy) {
			continue
		}
		var p Profile
		if err == nil {
			var link string
			if link, err = s.link(); err == nil {
				p, err = ParseLink(link)
			}
		}
		if err != nil {
			skipped++
			if firstErr == nil {
				firstErr = fmt.Errorf("%q: %w", node(n).text("name", "tag"), err)
			}
			continue
		}
		profiles = append(profiles, p)
	}
	if len(profiles) == 0 {
		if firstErr == nil {
			return nil, 0, fmt.Errorf("the %s subscription lists no servers", format)
		}
		return nil, skipped, fmt.Errorf("none of the %d servers of the %s subscription can be used; the first, %w", skipped, format, firstErr)
	}
	return profiles, skipped, nil
}

// ------------------------------------------------------------------ Clash --

// looksLikeClash reports whether text is a Clash configuration: YAML with a
// list of proxies at the top.
func looksLikeClash(text string) bool {
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimRight(line, " \r\t"), "proxies:") {
			return true
		}
	}
	return false
}

func parseClash(text string) ([]Profile, int, error) {
	var file struct {
		Proxies []any `yaml:"proxies"`
	}
	if err := yaml.Unmarshal([]byte(text), &file); err != nil {
		return nil, 0, fmt.Errorf("the Clash subscription cannot be read: %w", err)
	}
	return profilesFrom("Clash", file.Proxies, clashServer)
}

// clashStream reads the transport and TLS options Clash (mihomo) writes
// beside a server.
func clashStream(n node, q url.Values, tlsByDefault bool) error {
	network := n.text("network")
	switch network {
	case "", "tcp":
	case "ws":
		opts := n.child("ws-opts")
		q.Set("type", "ws")
		q.Set("path", opts.text("path"))
		q.Set("host", opts.child("headers").header("Host"))
		if opts.flag("v2ray-http-upgrade") {
			q.Set("type", "httpupgrade")
		}
		// Before "ws-opts" there were these.
		if q.Get("path") == "" {
			q.Set("path", n.text("ws-path"))
		}
		if q.Get("host") == "" {
			q.Set("host", n.child("ws-headers").header("Host"))
		}
	case "grpc":
		q.Set("type", "grpc")
		q.Set("serviceName", n.child("grpc-opts").text("grpc-service-name"))
	case "http":
		// What Clash calls "http" is plain TCP made to look like HTTP/1.1.
		opts := n.child("http-opts")
		q.Set("headerType", "http")
		q.Set("path", opts.first("path"))
		q.Set("host", opts.child("headers").header("Host"))
	default:
		return fmt.Errorf("the %q transport is not supported", network)
	}
	reality := n.child("reality-opts")
	switch {
	case reality != nil:
		q.Set("security", "reality")
		q.Set("pbk", reality.text("public-key"))
		q.Set("sid", reality.text("short-id"))
	case n.flag("tls") || tlsByDefault:
		q.Set("security", "tls")
	}
	if q.Get("security") != "" {
		q.Set("sni", n.text("servername", "sni"))
		q.Set("fp", n.text("client-fingerprint"))
		q.Set("alpn", n.list("alpn"))
		if n.flag("skip-cert-verify") && q.Get("security") == "tls" {
			q.Set("allowInsecure", "1")
		}
	}
	return nil
}

func clashServer(n node) (server, error) {
	s := server{name: n.text("name"), host: n.text("server"), port: n.number("port"), query: url.Values{}}
	kind := strings.ToLower(n.text("type"))
	switch kind {
	case "ss":
		if n.text("plugin") != "" {
			return s, errors.New("Shadowsocks with a plugin is not supported")
		}
		s.kind, s.method, s.secret = "ss", n.text("cipher"), n.text("password")
	case "vmess":
		s.kind, s.secret, s.alterID, s.method = "vmess", n.text("uuid"), n.number("alterId"), n.text("cipher")
		return s, clashStream(n, s.query, false)
	case "vless":
		s.kind, s.secret = "vless", n.text("uuid")
		s.query.Set("flow", n.text("flow"))
		return s, clashStream(n, s.query, false)
	case "trojan":
		s.kind, s.secret = "trojan", n.text("password")
		return s, clashStream(n, s.query, true)
	case "hysteria2":
		s.kind, s.secret = "hysteria2", n.text("password")
		s.query.Set("sni", n.text("sni"))
		s.query.Set("alpn", n.list("alpn"))
		s.query.Set("obfs", n.text("obfs"))
		s.query.Set("obfs-password", n.text("obfs-password"))
		if n.flag("skip-cert-verify") {
			s.query.Set("insecure", "1")
		}
	case "socks5", "http":
		if n.flag("tls") {
			return s, fmt.Errorf("%s over TLS is not supported", kind)
		}
		s.kind, s.username, s.secret = kind, n.text("username"), n.text("password")
	case "wireguard":
		s.kind, s.secret = "wireguard", n.text("private-key")
		s.query.Set("publickey", n.text("public-key"))
		s.query.Set("presharedkey", n.text("pre-shared-key"))
		s.query.Set("address", strings.Trim(n.text("ip")+","+n.text("ipv6"), ","))
		s.query.Set("reserved", n.list("reserved"))
		s.query.Set("mtu", n.text("mtu"))
	case "direct", "reject", "dns", "pass", "compatible", "":
		return s, errNotProxy
	default:
		s.kind = kind // refused by link(), in words that name it
	}
	return s, nil
}

// --------------------------------------------------------------- sing-box --

// singBoxOutbounds returns the outbounds of a sing-box configuration, or nil
// when the JSON is something else (an Xray configuration has outbounds too:
// there each says its "protocol", here its "type").
func singBoxOutbounds(text string) []any {
	var file struct {
		Outbounds []any `json:"outbounds"`
		Endpoints []any `json:"endpoints"` // where newer versions keep WireGuard
	}
	if json.Unmarshal([]byte(text), &file) != nil {
		return nil
	}
	all := append(file.Outbounds, file.Endpoints...)
	for _, entry := range all {
		if n, ok := entry.(map[string]any); ok {
			if _, xray := n["protocol"]; !xray && node(n).text("type") != "" {
				return all
			}
		}
	}
	return nil
}

// singBoxStream reads the "tls" and "transport" objects of an outbound.
func singBoxStream(n node, q url.Values) error {
	if t := n.child("transport"); t != nil {
		switch kind := t.text("type"); kind {
		case "":
		case "ws", "httpupgrade":
			q.Set("type", kind)
			q.Set("path", t.text("path"))
			q.Set("host", t.child("headers").header("Host"))
			if q.Get("host") == "" {
				q.Set("host", t.first("host"))
			}
		case "grpc":
			q.Set("type", "grpc")
			q.Set("serviceName", t.text("service_name"))
		case "http":
			// HTTP/2 over TLS, which the Xray core no longer has; without
			// TLS it is HTTP/1.1, which it does as a disguise of TCP.
			if n.child("tls").flag("enabled") {
				return errors.New(`the "http" transport over TLS (HTTP/2) is not supported`)
			}
			q.Set("headerType", "http")
			q.Set("path", t.text("path"))
			q.Set("host", t.first("host"))
		default:
			return fmt.Errorf("the %q transport is not supported", kind)
		}
	}
	tls := n.child("tls")
	if tls == nil || !tls.flag("enabled") {
		return nil
	}
	q.Set("security", "tls")
	q.Set("sni", tls.text("server_name"))
	q.Set("alpn", tls.list("alpn"))
	if utls := tls.child("utls"); utls.flag("enabled") {
		q.Set("fp", utls.text("fingerprint"))
	}
	if reality := tls.child("reality"); reality.flag("enabled") {
		q.Set("security", "reality")
		q.Set("pbk", reality.text("public_key"))
		q.Set("sid", reality.text("short_id"))
	} else if tls.flag("insecure") {
		q.Set("allowInsecure", "1")
	}
	return nil
}

func singBoxServer(n node) (server, error) {
	s := server{name: n.text("tag"), host: n.text("server"), port: n.number("server_port"), query: url.Values{}}
	kind := strings.ToLower(n.text("type"))
	switch kind {
	case "shadowsocks":
		if n.text("plugin") != "" {
			return s, errors.New("Shadowsocks with a plugin is not supported")
		}
		s.kind, s.method, s.secret = "ss", n.text("method"), n.text("password")
	case "vmess":
		s.kind, s.secret, s.alterID, s.method = "vmess", n.text("uuid"), n.number("alter_id"), n.text("security")
		return s, singBoxStream(n, s.query)
	case "vless":
		s.kind, s.secret = "vless", n.text("uuid")
		s.query.Set("flow", n.text("flow"))
		return s, singBoxStream(n, s.query)
	case "trojan":
		s.kind, s.secret = "trojan", n.text("password")
		return s, singBoxStream(n, s.query)
	case "hysteria2":
		s.kind, s.secret = "hysteria2", n.text("password")
		tls := n.child("tls")
		s.query.Set("sni", tls.text("server_name"))
		s.query.Set("alpn", tls.list("alpn"))
		if tls.flag("insecure") {
			s.query.Set("insecure", "1")
		}
		if obfs := n.child("obfs"); obfs != nil {
			s.query.Set("obfs", obfs.text("type"))
			s.query.Set("obfs-password", obfs.text("password"))
		}
	case "socks":
		if v := n.text("version"); v != "" && v != "5" {
			return s, fmt.Errorf("SOCKS%s is not supported", v)
		}
		s.kind, s.username, s.secret = "socks5", n.text("username"), n.text("password")
	case "http":
		if n.child("tls").flag("enabled") {
			return s, errors.New("http over TLS is not supported")
		}
		s.kind, s.username, s.secret = "http", n.text("username"), n.text("password")
	case "wireguard":
		s.kind, s.secret = "wireguard", n.text("private_key")
		peer := n
		if peers, _ := n["peers"].([]any); len(peers) > 0 {
			if first, ok := peers[0].(map[string]any); ok {
				peer = node(first)
				s.host, s.port = peer.text("address", "server"), peer.number("port", "server_port")
			}
		}
		s.query.Set("publickey", peer.text("public_key", "peer_public_key"))
		s.query.Set("presharedkey", peer.text("pre_shared_key"))
		s.query.Set("reserved", peer.list("reserved"))
		s.query.Set("address", n.list("address", "local_address"))
		s.query.Set("mtu", n.text("mtu"))
	case "direct", "block", "dns", "selector", "urltest", "":
		return s, errNotProxy
	default:
		s.kind = kind // refused by link(), in words that name it
	}
	return s, nil
}
