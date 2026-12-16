// Package xray runs the Xray core (github.com/XTLS/Xray-core) as a helper
// program for the protocols it speaks. The core is not part of the app: it
// is downloaded on request into the data folder (see Install), started with
// a local SOCKS5 port in front of the user's server (see Start), and the app
// then uses that port like any other SOCKS5 server.
package xray

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// Outline is what a server of type "xray" was written as, understood far
// enough to run it: a share link, one outbound, or a whole configuration.
type Outline struct {
	// Name is the name the link carries, if any.
	Name string
	// Host and Port are the first server the configuration connects to, for
	// display. Servers are all of them (host names or addresses): what the
	// core itself must be able to reach without going through the app.
	Host    string
	Port    int
	Servers []string

	config map[string]any
}

// Parse reads what the user entered: a share link (see LinkSchemes), or
// Xray JSON (a full configuration with "outbounds", or a
// single outbound object).
func Parse(text string) (*Outline, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return nil, errors.New("the Xray configuration is empty: paste a share link or Xray JSON")
	}
	o := &Outline{}
	if strings.HasPrefix(text, "{") {
		var doc map[string]any
		if err := json.Unmarshal([]byte(text), &doc); err != nil {
			return nil, fmt.Errorf("the Xray configuration is not valid JSON: %w", err)
		}
		switch {
		case len(list(doc["outbounds"])) > 0:
			o.config = doc
		case str(doc["protocol"]) != "":
			o.config = map[string]any{"outbounds": []any{doc}}
		default:
			return nil, errors.New(`the Xray JSON has neither "outbounds" nor a "protocol": expected a configuration or one outbound`)
		}
	} else {
		outbound, name, err := parseLink(text)
		if err != nil {
			return nil, err
		}
		o.Name = name
		o.config = map[string]any{"outbounds": []any{outbound}}
	}
	o.findServers()
	if len(o.Servers) == 0 {
		return nil, errors.New("the Xray configuration names no server to connect to")
	}
	return o, nil
}

// previousTag names the outbound added by Through.
const previousTag = "netro-previous"

// Through returns the outline with every connection of its servers made
// through the SOCKS5 proxy on the given port of this machine: that is how a
// server becomes a later node of a chain, the port leading through the nodes
// before it. Only TCP gets through, so servers reached over UDP are refused.
func (o *Outline) Through(port int) (*Outline, error) {
	raw, err := json.Marshal(o.config)
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	outbounds := list(doc["outbounds"])
	for _, ob := range outbounds {
		m, _ := ob.(map[string]any)
		protocol := str(m["protocol"])
		switch protocol {
		case "freedom", "blackhole", "dns", "loopback", "":
			continue
		}
		stream, _ := m["streamSettings"].(map[string]any)
		if stream == nil {
			stream = map[string]any{}
			m["streamSettings"] = stream
		}
		switch network := str(stream["network"]); {
		case protocol == "wireguard" || protocol == "hysteria" || network == "kcp" || network == "mkcp" || network == "hysteria" || network == "quic":
			return nil, fmt.Errorf("%s reaches its server over UDP, which a chain cannot carry: it can only be the first node", o.label(protocol, network))
		}
		sockopt, _ := stream["sockopt"].(map[string]any)
		if sockopt == nil {
			sockopt = map[string]any{}
			stream["sockopt"] = sockopt
		}
		if str(sockopt["dialerProxy"]) == "" && m["proxySettings"] == nil {
			sockopt["dialerProxy"] = previousTag
		}
	}
	doc["outbounds"] = append(outbounds, map[string]any{
		"tag":      previousTag,
		"protocol": "socks",
		"settings": map[string]any{"servers": []any{map[string]any{"address": "127.0.0.1", "port": port}}},
	})
	next := *o
	next.config = doc
	return &next, nil
}

func (o *Outline) label(protocol, network string) string {
	if network == "kcp" || network == "mkcp" || network == "quic" {
		return "the " + network + " transport"
	}
	return protocol
}

// keptSections are the parts of a whole Xray configuration that are run:
// how to reach the servers and what goes where. The rest is left out, since
// the JSON may come from a subscription, that is from someone else, and a
// core runs on this machine with what it says: "api" and "metrics" open
// ports of their own, "reverse" lets the far end into this machine's
// network, and inbounds are the app's (see Config). Whatever Xray adds in
// the future is left out too until it is known to be harmless.
var keptSections = []string{"outbounds", "routing", "dns", "fakedns", "policy", "observatory", "burstObservatory", "transport"}

// keptLog are the settings of "log" that are kept: not "access" and
// "error", which name files the core would write to.
var keptLog = []string{"loglevel", "dnsLog", "maskAddress"}

// Config returns the configuration to run: the user's (what keptSections
// allows of it), with a SOCKS5 port on this machine as its only way in.
func (o *Outline) Config(port int) ([]byte, error) {
	doc := make(map[string]any, len(keptSections)+2)
	for _, k := range keptSections {
		if v, ok := o.config[k]; ok {
			doc[k] = v
		}
	}
	doc["policy"] = withTimeouts(doc["policy"])
	doc["inbounds"] = []any{map[string]any{
		"tag":      "netro",
		"listen":   "127.0.0.1",
		"port":     port,
		"protocol": "socks",
		"settings": map[string]any{"auth": "noauth", "udp": true, "ip": "127.0.0.1"},
	}}
	// Not a line per connection: the app keeps its own log. What the core
	// says goes to its output, which the app reads.
	log := map[string]any{"loglevel": "warning", "access": "none"}
	if theirs, ok := o.config["log"].(map[string]any); ok {
		for _, k := range keptLog {
			if v, ok := theirs[k]; ok {
				log[k] = v
			}
		}
	}
	doc["log"] = log
	return json.Marshal(doc)
}

// levelTimeouts replace the core's own defaults (connIdle 300, uplinkOnly 2,
// downlinkOnly 5 seconds), which cut what the app's own relay keeps:
// connections that are quiet for minutes (SSH, push mail, long polls), and a
// download that goes on after the client has finished sending, which the
// relay gives two minutes (relay.halfCloseLinger). Dead connections are still
// found by TCP keepalive.
var levelTimeouts = map[string]any{
	"connIdle":     3600,
	"uplinkOnly":   120,
	"downlinkOnly": 120,
}

// withTimeouts returns policy with levelTimeouts filled in for level 0 (the
// level of the app's inbound), where the configuration does not set them.
func withTimeouts(policy any) map[string]any {
	out := map[string]any{}
	if m, ok := policy.(map[string]any); ok {
		maps.Copy(out, m)
	}
	levels := map[string]any{}
	if m, ok := out["levels"].(map[string]any); ok {
		maps.Copy(levels, m)
	}
	level := map[string]any{}
	if m, ok := levels["0"].(map[string]any); ok {
		maps.Copy(level, m)
	}
	for k, v := range levelTimeouts {
		if _, set := level[k]; !set {
			level[k] = v
		}
	}
	levels["0"] = level
	out["levels"] = levels
	return out
}

func (o *Outline) findServers() {
	seen := map[string]bool{}
	add := func(entry any) {
		m, _ := entry.(map[string]any)
		host := str(m["address"])
		if host == "" || seen[host] {
			return
		}
		seen[host] = true
		o.Servers = append(o.Servers, host)
		if o.Host == "" {
			o.Host, o.Port = host, num(m["port"])
		}
	}
	for _, ob := range list(o.config["outbounds"]) {
		m, _ := ob.(map[string]any)
		settings, _ := m["settings"].(map[string]any)
		for _, v := range list(settings["vnext"]) {
			add(v)
		}
		for _, v := range list(settings["servers"]) {
			add(v)
		}
		add(settings)                               // the flat form: {"address": ..., "port": ...}
		for _, v := range list(settings["peers"]) { // WireGuard: {"endpoint": "host:port"}
			peer, _ := v.(map[string]any)
			if host, port, err := net.SplitHostPort(str(peer["endpoint"])); err == nil {
				add(map[string]any{"address": host, "port": port})
			}
		}
	}
}

func list(v any) []any { l, _ := v.([]any); return l }

func str(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	}
	return ""
}

func num(v any) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	case string:
		n, _ := strconv.Atoi(x)
		return n
	}
	return 0
}

// LinkSchemes are the share links Parse understands.
var LinkSchemes = []string{"vless", "vmess", "trojan", "ss", "hysteria2", "hy2", "wireguard", "wg"}

func parseLink(text string) (outbound map[string]any, name string, err error) {
	scheme, _, found := strings.Cut(text, "://")
	if !found {
		return nil, "", errors.New("not a share link or Xray JSON: expected vless://, vmess://, trojan://, ss://, hysteria2://, wireguard:// or text starting with {")
	}
	switch strings.ToLower(scheme) {
	case "vless", "trojan":
		return parseStandard(strings.ToLower(scheme), text)
	case "vmess":
		return parseVMess(text)
	case "ss":
		return parseShadowsocks(text)
	case "hysteria2", "hy2":
		return parseHysteria2(text)
	case "wireguard", "wg":
		return parseWireGuard(text)
	case "tuic", "hysteria", "juicity", "naive+https", "anytls":
		return nil, "", fmt.Errorf("%s:// links cannot be used: the Xray core does not speak that protocol", scheme)
	}
	return nil, "", fmt.Errorf("%s:// links are not supported (vless, vmess, trojan, ss, hysteria2 and wireguard are)", scheme)
}

func hostPort(u *url.URL) (string, int, error) {
	port, _ := strconv.Atoi(u.Port())
	if u.Hostname() == "" || port < 1 || port > 65535 {
		return "", 0, errors.New("the link needs a server address and a port")
	}
	return u.Hostname(), port, nil
}

// parseStandard reads vless://id@host:port?...#name and trojan://password@host:port?...#name.
func parseStandard(protocol, text string) (map[string]any, string, error) {
	u, err := url.Parse(text)
	if err != nil {
		return nil, "", fmt.Errorf("the link cannot be read: %w", err)
	}
	host, port, err := hostPort(u)
	if err != nil {
		return nil, "", err
	}
	secret := u.User.Username()
	if secret == "" {
		return nil, "", errors.New("the link has no user id or password before the @")
	}
	q := u.Query()
	p := streamParams{
		network: q.Get("type"), security: q.Get("security"), sni: q.Get("sni"), fingerprint: q.Get("fp"),
		alpn: q.Get("alpn"), insecure: q.Get("allowInsecure") == "1" || q.Get("allowInsecure") == "true" || q.Get("insecure") == "1",
		publicKey: q.Get("pbk"), shortID: q.Get("sid"), spiderX: q.Get("spx"),
		host: q.Get("host"), path: q.Get("path"), serviceName: q.Get("serviceName"), authority: q.Get("authority"),
		headerType: q.Get("headerType"), mode: q.Get("mode"), seed: q.Get("seed"), extra: q.Get("extra"),
		pinned: q.Get("pcs"), verifyName: q.Get("vcn"), ech: q.Get("ech"), mldsa: q.Get("pqv"), mtu: q.Get("mtu"), tti: q.Get("tti"),
	}
	var settings map[string]any
	if protocol == "vless" {
		user := map[string]any{"id": secret, "encryption": "none"}
		if e := q.Get("encryption"); e != "" {
			user["encryption"] = e
		}
		if flow := q.Get("flow"); flow != "" {
			user["flow"] = flow
		}
		settings = map[string]any{"vnext": []any{map[string]any{"address": host, "port": port, "users": []any{user}}}}
	} else {
		if p.security == "" {
			p.security = "tls" // what trojan is, unless the link says otherwise
		}
		settings = map[string]any{"servers": []any{map[string]any{"address": host, "port": port, "password": secret}}}
	}
	stream, err := p.build()
	if err != nil {
		return nil, "", err
	}
	if fm := q.Get("fm"); fm != "" { // FinalMask, as JSON
		var mask map[string]any
		if err := json.Unmarshal([]byte(fm), &mask); err != nil {
			return nil, "", errors.New("fm= in the link is not JSON")
		}
		stream["finalmask"] = mask
	}
	return map[string]any{"protocol": protocol, "settings": settings, "streamSettings": stream}, u.Fragment, nil
}

func decodeBase64(s string) ([]byte, error) {
	s = strings.TrimRight(strings.TrimSpace(s), "=")
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(s)
}

// parseVMess reads vmess://<base64 of a JSON object>, the form every client exports.
func parseVMess(text string) (map[string]any, string, error) {
	raw, err := decodeBase64(text[len("vmess://"):])
	if err != nil {
		return nil, "", errors.New("the vmess:// link is not base64 text")
	}
	var v map[string]any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, "", errors.New("the vmess:// link does not hold the usual JSON description")
	}
	host, port, id := str(v["add"]), num(v["port"]), str(v["id"])
	if host == "" || port < 1 || port > 65535 || id == "" {
		return nil, "", errors.New("the vmess:// link needs an address, a port and an id")
	}
	security := str(v["scy"])
	if security == "" {
		security = "auto"
	}
	p := streamParams{
		network: str(v["net"]), security: str(v["tls"]), sni: str(v["sni"]), fingerprint: str(v["fp"]), alpn: str(v["alpn"]),
		host: str(v["host"]), path: str(v["path"]), headerType: str(v["type"]),
		insecure: str(v["allowInsecure"]) == "1" || str(v["allowInsecure"]) == "true" || v["allowInsecure"] == true,
	}
	if p.network == "grpc" {
		// For gRPC these three fields carry other things by convention.
		p.serviceName, p.path = p.path, ""
		p.authority, p.host = p.host, ""
		p.mode, p.headerType = p.headerType, ""
	}
	if p.headerType == "none" {
		p.headerType = ""
	}
	stream, err := p.build()
	if err != nil {
		return nil, "", err
	}
	user := map[string]any{"id": id, "alterId": num(v["aid"]), "security": security}
	settings := map[string]any{"vnext": []any{map[string]any{"address": host, "port": port, "users": []any{user}}}}
	return map[string]any{"protocol": "vmess", "settings": settings, "streamSettings": stream}, str(v["ps"]), nil
}

// parseShadowsocks reads both common forms: ss://base64(method:password)@host:port#name
// and ss://base64(method:password@host:port)#name.
func parseShadowsocks(text string) (map[string]any, string, error) {
	body := text[len("ss://"):]
	body, fragment, _ := strings.Cut(body, "#")
	name, _ := url.PathUnescape(fragment)
	body, query, _ := strings.Cut(body, "?")
	if q, _ := url.ParseQuery(query); q.Get("plugin") != "" {
		return nil, "", errors.New("ss:// links with a plugin are not supported")
	}
	body = strings.TrimSuffix(body, "/")
	userinfo, address, found := strings.Cut(body, "@")
	if !found {
		raw, err := decodeBase64(body)
		if err != nil {
			return nil, "", errors.New("the ss:// link cannot be read")
		}
		at := strings.LastIndex(string(raw), "@")
		if at < 0 {
			return nil, "", errors.New("the ss:// link cannot be read")
		}
		userinfo, address = string(raw[:at]), string(raw[at+1:])
	} else if raw, err := decodeBase64(userinfo); err == nil && strings.Contains(string(raw), ":") {
		userinfo = string(raw)
	} else if plain, err := url.PathUnescape(userinfo); err == nil {
		userinfo = plain
	}
	method, password, found := strings.Cut(userinfo, ":")
	host, portText, err := net.SplitHostPort(address)
	port, _ := strconv.Atoi(portText)
	if !found || err != nil || host == "" || port < 1 || port > 65535 {
		return nil, "", errors.New("the ss:// link needs a method, a password, an address and a port")
	}
	server := map[string]any{"address": host, "port": port, "method": method, "password": password}
	return map[string]any{"protocol": "shadowsocks", "settings": map[string]any{"servers": []any{server}}}, name, nil
}

// parseHysteria2 reads hysteria2://password@host:port?sni=...&obfs=salamander&obfs-password=...&pinSHA256=...#name
// (also written hy2://), as the Hysteria project defines it.
func parseHysteria2(text string) (map[string]any, string, error) {
	u, err := url.Parse(text)
	if err != nil {
		return nil, "", errors.New("the hysteria2:// link cannot be read (a list or range of ports, for port hopping, is not supported: write the server as Xray JSON)")
	}
	host, port, err := hostPort(u)
	if err != nil {
		return nil, "", err
	}
	auth := u.User.String() // "password", or "user:password" for servers that want both
	if plain, err := url.PathUnescape(auth); err == nil {
		auth = plain
	}
	q := u.Query()
	tls := map[string]any{}
	if sni := q.Get("sni"); sni != "" {
		tls["serverName"] = sni
	}
	if pin := q.Get("pinSHA256"); pin != "" {
		tls["pinnedPeerCertSha256"] = strings.NewReplacer(":", "", " ", "").Replace(pin)
	} else if pin := q.Get("pcs"); pin != "" {
		tls["pinnedPeerCertSha256"] = pin
	} else if q.Get("insecure") == "1" || q.Get("insecure") == "true" {
		tls["allowInsecure"] = true // refused by current cores, which then say what to use instead
	}
	if alpn := q.Get("alpn"); alpn != "" {
		tls["alpn"] = splitList(alpn)
	}
	stream := map[string]any{
		"network":          "hysteria",
		"hysteriaSettings": map[string]any{"version": 2, "auth": auth},
		"security":         "tls",
		"tlsSettings":      tls,
	}
	switch obfs := q.Get("obfs"); obfs {
	case "", "none":
	case "salamander":
		stream["finalmask"] = map[string]any{"udp": []any{map[string]any{"type": "salamander", "settings": map[string]any{"password": q.Get("obfs-password")}}}}
	default:
		return nil, "", fmt.Errorf("the %q obfuscation of this hysteria2:// link is not supported", obfs)
	}
	settings := map[string]any{"version": 2, "address": host, "port": port}
	return map[string]any{"protocol": "hysteria", "settings": settings, "streamSettings": stream}, u.Fragment, nil
}

// parseWireGuard reads wireguard://privatekey@host:port?publickey=...&address=10.0.0.2/32,...&reserved=1,2,3&mtu=1420&presharedkey=...#name
// (also written wg://), the form other clients export.
func parseWireGuard(text string) (map[string]any, string, error) {
	u, err := url.Parse(text)
	if err != nil {
		return nil, "", fmt.Errorf("the link cannot be read: %w", err)
	}
	host, port, err := hostPort(u)
	if err != nil {
		return nil, "", err
	}
	q := url.Values{}
	for key, values := range u.Query() {
		q[strings.ToLower(key)] = values
	}
	secret := u.User.Username()
	if secret == "" {
		secret = q.Get("privatekey")
	}
	if secret == "" || q.Get("publickey") == "" {
		return nil, "", errors.New("the wireguard:// link needs the private key (before the @) and publickey=")
	}
	peer := map[string]any{"publicKey": q.Get("publickey"), "endpoint": net.JoinHostPort(host, strconv.Itoa(port))}
	if psk := q.Get("presharedkey"); psk != "" {
		peer["preSharedKey"] = psk
	}
	if keep, _ := strconv.Atoi(q.Get("keepalive")); keep > 0 {
		peer["keepAlive"] = keep
	}
	settings := map[string]any{"secretKey": secret, "peers": []any{peer}}
	address := q.Get("address")
	if address == "" {
		address = q.Get("ip")
	}
	if address != "" {
		settings["address"] = splitList(address)
	}
	if mtu, _ := strconv.Atoi(q.Get("mtu")); mtu > 0 {
		settings["mtu"] = mtu
	}
	if reserved := q.Get("reserved"); reserved != "" {
		var bytes []any
		for _, part := range splitList(reserved) {
			n, err := strconv.Atoi(part.(string))
			if err != nil || n < 0 || n > 255 {
				return nil, "", errors.New("reserved= in the wireguard:// link must be three numbers from 0 to 255")
			}
			bytes = append(bytes, n)
		}
		if len(bytes) != 3 {
			return nil, "", errors.New("reserved= in the wireguard:// link must be three numbers from 0 to 255")
		}
		settings["reserved"] = bytes
	}
	return map[string]any{"protocol": "wireguard", "settings": settings}, u.Fragment, nil
}

// streamParams are the transport and security options a link can carry.
type streamParams struct {
	network, security, sni, fingerprint, alpn string
	insecure                                  bool
	pinned, verifyName, ech, mldsa            string
	publicKey, shortID, spiderX               string
	host, path, serviceName, authority        string
	headerType, mode, seed, extra, mtu, tti   string
}

func (p streamParams) build() (map[string]any, error) {
	stream := map[string]any{}
	put := func(m map[string]any, key, value string) {
		if value != "" {
			m[key] = value
		}
	}
	switch p.network {
	case "", "tcp", "raw":
		stream["network"] = "tcp"
		if p.headerType == "http" {
			request := map[string]any{"path": []any{"/"}}
			if p.path != "" {
				request["path"] = splitList(p.path)
			}
			if p.host != "" {
				request["headers"] = map[string]any{"Host": splitList(p.host)}
			}
			stream["tcpSettings"] = map[string]any{"header": map[string]any{"type": "http", "request": request}}
		}
	case "ws":
		stream["network"] = "ws"
		s := map[string]any{}
		put(s, "path", p.path)
		put(s, "host", p.host)
		stream["wsSettings"] = s
	case "grpc":
		stream["network"] = "grpc"
		s := map[string]any{"multiMode": p.mode == "multi"}
		put(s, "serviceName", p.serviceName)
		put(s, "authority", p.authority)
		stream["grpcSettings"] = s
	case "httpupgrade":
		stream["network"] = "httpupgrade"
		s := map[string]any{}
		put(s, "path", p.path)
		put(s, "host", p.host)
		stream["httpupgradeSettings"] = s
	case "xhttp", "splithttp":
		stream["network"] = "xhttp"
		s := map[string]any{}
		put(s, "path", p.path)
		put(s, "host", p.host)
		put(s, "mode", p.mode)
		if p.extra != "" {
			var extra map[string]any
			if json.Unmarshal([]byte(p.extra), &extra) == nil {
				s["extra"] = extra
			}
		}
		stream["xhttpSettings"] = s
	case "kcp":
		// The core dropped mKCP's seed and packet headers (they moved to
		// "finalmask"); it would ignore them here and then not get through.
		if p.seed != "" || (p.headerType != "" && p.headerType != "none") {
			return nil, errors.New("mKCP with a seed or a header type cannot be written as a link any more: write the server as Xray JSON, with the header under \"finalmask\"")
		}
		stream["network"] = "kcp"
		s := map[string]any{}
		if mtu, _ := strconv.Atoi(p.mtu); mtu > 0 {
			s["mtu"] = mtu
		}
		if tti, _ := strconv.Atoi(p.tti); tti > 0 {
			s["tti"] = tti
		}
		stream["kcpSettings"] = s
	case "h2", "http", "quic":
		return nil, fmt.Errorf("the %q transport was removed from the Xray core (it was replaced by XHTTP), so this link cannot be used as it is", p.network)
	default:
		return nil, fmt.Errorf("the %q transport of this link is not supported here: write the server as Xray JSON instead", p.network)
	}
	switch p.security {
	case "", "none":
	case "tls":
		stream["security"] = "tls"
		s := map[string]any{}
		put(s, "serverName", p.sni)
		put(s, "fingerprint", p.fingerprint)
		if p.alpn != "" {
			s["alpn"] = splitList(p.alpn)
		}
		put(s, "pinnedPeerCertSha256", p.pinned)
		put(s, "verifyPeerCertByName", p.verifyName)
		put(s, "echConfigList", p.ech)
		if p.insecure && p.pinned == "" {
			// Current cores refuse this as it is: before one is started the
			// app replaces it by the certificate the server shows (pin.go).
			s["allowInsecure"] = true
		}
		stream["tlsSettings"] = s
	case "reality":
		stream["security"] = "reality"
		s := map[string]any{"fingerprint": "chrome"}
		put(s, "serverName", p.sni)
		put(s, "fingerprint", p.fingerprint)
		put(s, "publicKey", p.publicKey)
		put(s, "shortId", p.shortID)
		put(s, "spiderX", p.spiderX)
		put(s, "mldsa65Verify", p.mldsa)
		stream["realitySettings"] = s
	default:
		return nil, fmt.Errorf("the %q security of this link is not supported here: write the server as Xray JSON instead", p.security)
	}
	return stream, nil
}

func splitList(s string) []any {
	var out []any
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}
