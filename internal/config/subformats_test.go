package config

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"netro/internal/xray"
)

// outbound returns the Xray outbound a profile comes to, as a tree to look into.
func outbound(t *testing.T, p Profile) map[string]any {
	t.Helper()
	if p.Type != ProxyXray {
		t.Fatalf("%s is not an Xray server: %+v", p.Name, p)
	}
	o, err := xray.Parse(p.Xray)
	if err != nil {
		t.Fatalf("%s: %v", p.Name, err)
	}
	data, err := o.Config(1080)
	if err != nil {
		t.Fatalf("%s: %v", p.Name, err)
	}
	var config struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(data, &config); err != nil || len(config.Outbounds) == 0 {
		t.Fatalf("%s: %v", p.Name, err)
	}
	return config.Outbounds[0]
}

// at walks into nested maps and lists: at(o, "settings", "vnext", 0, "port").
func at(v any, path ...any) any {
	for _, step := range path {
		switch key := step.(type) {
		case string:
			m, _ := v.(map[string]any)
			v = m[key]
		case int:
			l, _ := v.([]any)
			if key >= len(l) {
				return nil
			}
			v = l[key]
		}
	}
	return v
}

func byName(t *testing.T, profiles []Profile, name string) Profile {
	t.Helper()
	for _, p := range profiles {
		if p.Name == name {
			return p
		}
	}
	t.Fatalf("no server called %q among %d", name, len(profiles))
	return Profile{}
}

const clashFile = `
mixed-port: 7890
mode: rule
proxies:
  - {name: "SS 香港", type: ss, server: ss.example.com, port: 8388, cipher: aes-256-gcm, password: "p@ss:word"}
  - name: VMess WS
    type: vmess
    server: vm.example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    alterId: 0
    cipher: auto
    tls: true
    servername: sni.example.com
    skip-cert-verify: true
    network: ws
    ws-opts:
      path: /ws?ed=2048
      headers:
        Host: host.example.com
  - name: VLESS Reality
    type: vless
    server: 203.0.113.7
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    flow: xtls-rprx-vision
    tls: true
    servername: www.example.org
    client-fingerprint: chrome
    reality-opts:
      public-key: SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc
      short-id: 6ba85179e30d4fc2
  - {name: VLESS gRPC, type: vless, server: "2001:db8::1", port: 2053, uuid: b831381d-6324-4d53-ad4f-8cda48b30811, tls: true, network: grpc, grpc-opts: {grpc-service-name: svc}, alpn: [h2]}
  - {name: Trojan, type: trojan, server: tr.example.com, port: 443, password: secret, sni: tr-sni.example.com}
  - {name: Hy2, type: hysteria2, server: hy.example.com, port: 8443, password: pw, sni: hy.example.com, obfs: salamander, obfs-password: mask}
  - {name: Socks, type: socks5, server: s.example.com, port: 1080, username: u, password: p}
  - {name: Http, type: http, server: h.example.com, port: 8080}
  - {name: Tuic, type: tuic, server: t.example.com, port: 443, uuid: x, password: y}
  - {name: SS plugin, type: ss, server: p.example.com, port: 443, cipher: aes-128-gcm, password: x, plugin: obfs}
  - {name: H2, type: vmess, server: h2.example.com, port: 443, uuid: b831381d-6324-4d53-ad4f-8cda48b30811, tls: true, network: h2}
proxy-groups:
  - {name: Auto, type: url-test, proxies: [Trojan, Hy2]}
rules:
  - MATCH,Auto
`

func TestClashSubscription(t *testing.T) {
	for label, body := range map[string]string{
		"plain":  clashFile,
		"base64": base64.StdEncoding.EncodeToString([]byte(clashFile)),
		"CRLF":   strings.ReplaceAll(clashFile, "\n", "\r\n"),
	} {
		profiles, skipped, err := ParseServerList([]byte(body))
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		if len(profiles) != 8 || skipped != 3 {
			t.Fatalf("%s: %d servers, %d skipped; want 8 and 3", label, len(profiles), skipped)
		}
	}
	profiles, _, _ := ParseServerList([]byte(clashFile))

	ss := outbound(t, byName(t, profiles, "SS 香港"))
	if at(ss, "protocol") != "shadowsocks" || at(ss, "settings", "servers", 0, "method") != "aes-256-gcm" || at(ss, "settings", "servers", 0, "password") != "p@ss:word" || at(ss, "settings", "servers", 0, "address") != "ss.example.com" {
		t.Errorf("ss: %v", ss)
	}
	vm := outbound(t, byName(t, profiles, "VMess WS"))
	if at(vm, "protocol") != "vmess" || at(vm, "streamSettings", "network") != "ws" || at(vm, "streamSettings", "wsSettings", "path") != "/ws?ed=2048" ||
		at(vm, "streamSettings", "wsSettings", "host") != "host.example.com" || at(vm, "streamSettings", "tlsSettings", "serverName") != "sni.example.com" ||
		at(vm, "streamSettings", "tlsSettings", "allowInsecure") != true || at(vm, "settings", "vnext", 0, "users", 0, "security") != "auto" {
		t.Errorf("vmess: %v", vm)
	}
	vr := outbound(t, byName(t, profiles, "VLESS Reality"))
	if at(vr, "streamSettings", "security") != "reality" || at(vr, "streamSettings", "realitySettings", "publicKey") != "SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc" ||
		at(vr, "streamSettings", "realitySettings", "shortId") != "6ba85179e30d4fc2" || at(vr, "streamSettings", "realitySettings", "serverName") != "www.example.org" ||
		at(vr, "settings", "vnext", 0, "users", 0, "flow") != "xtls-rprx-vision" || at(vr, "settings", "vnext", 0, "address") != "203.0.113.7" {
		t.Errorf("vless reality: %v", vr)
	}
	vg := outbound(t, byName(t, profiles, "VLESS gRPC"))
	if at(vg, "streamSettings", "network") != "grpc" || at(vg, "streamSettings", "grpcSettings", "serviceName") != "svc" || at(vg, "settings", "vnext", 0, "address") != "2001:db8::1" ||
		at(vg, "streamSettings", "tlsSettings", "alpn", 0) != "h2" {
		t.Errorf("vless grpc: %v", vg)
	}
	tr := outbound(t, byName(t, profiles, "Trojan"))
	if at(tr, "protocol") != "trojan" || at(tr, "streamSettings", "security") != "tls" || at(tr, "streamSettings", "tlsSettings", "serverName") != "tr-sni.example.com" || at(tr, "settings", "servers", 0, "password") != "secret" {
		t.Errorf("trojan: %v", tr)
	}
	hy := outbound(t, byName(t, profiles, "Hy2"))
	if at(hy, "protocol") != "hysteria" || at(hy, "streamSettings", "hysteriaSettings", "auth") != "pw" || at(hy, "streamSettings", "finalmask", "udp", 0, "settings", "password") != "mask" {
		t.Errorf("hysteria2: %v", hy)
	}
	if s := byName(t, profiles, "Socks"); s.Type != ProxySOCKS5 || s.Host != "s.example.com" || s.Port != 1080 || s.Username != "u" || s.Password != "p" {
		t.Errorf("socks5: %+v", s)
	}
	if h := byName(t, profiles, "Http"); h.Type != ProxyHTTP || h.Port != 8080 {
		t.Errorf("http: %+v", h)
	}

	// Nothing usable says why.
	_, _, err := ParseServerList([]byte("proxies:\n  - {name: T, type: tuic, server: a, port: 1}\n"))
	if err == nil || !strings.Contains(err.Error(), "tuic") || !strings.Contains(err.Error(), `"T"`) {
		t.Errorf("only an unusable server: %v", err)
	}
	if _, _, err := ParseServerList([]byte("proxies: []\nrules: []\n")); err == nil || !strings.Contains(err.Error(), "no servers") {
		t.Errorf("no proxies: %v", err)
	}
	if _, _, err := ParseServerList([]byte("proxies:\n  - {name: [broken\n")); err == nil {
		t.Error("broken YAML was read")
	}
}

const singBoxFile = `{
  "log": {"level": "info"},
  "outbounds": [
    {"type": "selector", "tag": "proxy", "outbounds": ["vless-reality", "trojan-ws"]},
    {"type": "direct", "tag": "direct"},
    {"type": "vless", "tag": "vless-reality", "server": "203.0.113.9", "server_port": 443, "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "flow": "xtls-rprx-vision",
     "tls": {"enabled": true, "server_name": "www.example.org", "utls": {"enabled": true, "fingerprint": "firefox"}, "reality": {"enabled": true, "public_key": "SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc", "short_id": "0123abcd"}}},
    {"type": "trojan", "tag": "trojan-ws", "server": "tr.example.com", "server_port": 8443, "password": "secret",
     "tls": {"enabled": true, "server_name": "tr.example.com", "insecure": true, "alpn": ["http/1.1"]},
     "transport": {"type": "ws", "path": "/tr", "headers": {"Host": "cdn.example.com"}}},
    {"type": "vmess", "tag": "vmess-grpc", "server": "vm.example.com", "server_port": 443, "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "security": "aes-128-gcm", "alter_id": 0,
     "tls": {"enabled": true}, "transport": {"type": "grpc", "service_name": "g"}},
    {"type": "shadowsocks", "tag": "ss", "server": "ss.example.com", "server_port": 8388, "method": "2022-blake3-aes-128-gcm", "password": "a2V5a2V5a2V5a2V5a2V5aw=="},
    {"type": "hysteria2", "tag": "hy2", "server": "hy.example.com", "server_port": 443, "password": "pw", "obfs": {"type": "salamander", "password": "mask"}, "tls": {"enabled": true, "server_name": "hy.example.com"}},
    {"type": "socks", "tag": "socks", "server": "s.example.com", "server_port": 1080, "username": "u", "password": "p"},
    {"type": "tuic", "tag": "tuic", "server": "t.example.com", "server_port": 443, "uuid": "x", "password": "y"},
    {"type": "vless", "tag": "h2", "server": "h.example.com", "server_port": 443, "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "tls": {"enabled": true}, "transport": {"type": "http", "host": ["h.example.com"]}}
  ],
  "route": {"final": "proxy"}
}`

func TestSingBoxSubscription(t *testing.T) {
	profiles, skipped, err := ParseServerList([]byte(singBoxFile))
	if err != nil {
		t.Fatal(err)
	}
	if len(profiles) != 6 || skipped != 2 {
		t.Fatalf("%d servers, %d skipped; want 6 and 2", len(profiles), skipped)
	}
	vr := outbound(t, byName(t, profiles, "vless-reality"))
	if at(vr, "streamSettings", "security") != "reality" || at(vr, "streamSettings", "realitySettings", "shortId") != "0123abcd" || at(vr, "streamSettings", "realitySettings", "fingerprint") != "firefox" ||
		at(vr, "streamSettings", "realitySettings", "serverName") != "www.example.org" || at(vr, "settings", "vnext", 0, "users", 0, "flow") != "xtls-rprx-vision" {
		t.Errorf("vless reality: %v", vr)
	}
	tr := outbound(t, byName(t, profiles, "trojan-ws"))
	if at(tr, "streamSettings", "network") != "ws" || at(tr, "streamSettings", "wsSettings", "path") != "/tr" || at(tr, "streamSettings", "wsSettings", "host") != "cdn.example.com" ||
		at(tr, "streamSettings", "tlsSettings", "allowInsecure") != true || at(tr, "streamSettings", "tlsSettings", "alpn", 0) != "http/1.1" || at(tr, "settings", "servers", 0, "port") != float64(8443) {
		t.Errorf("trojan ws: %v", tr)
	}
	vm := outbound(t, byName(t, profiles, "vmess-grpc"))
	if at(vm, "streamSettings", "network") != "grpc" || at(vm, "streamSettings", "grpcSettings", "serviceName") != "g" || at(vm, "streamSettings", "security") != "tls" || at(vm, "settings", "vnext", 0, "users", 0, "security") != "aes-128-gcm" {
		t.Errorf("vmess grpc: %v", vm)
	}
	ss := outbound(t, byName(t, profiles, "ss"))
	if at(ss, "settings", "servers", 0, "method") != "2022-blake3-aes-128-gcm" || at(ss, "settings", "servers", 0, "password") != "a2V5a2V5a2V5a2V5a2V5aw==" {
		t.Errorf("ss: %v", ss)
	}
	if s := byName(t, profiles, "socks"); s.Type != ProxySOCKS5 || s.Username != "u" {
		t.Errorf("socks: %+v", s)
	}
	byName(t, profiles, "hy2")

	// An Xray configuration is still one server, read as before.
	x := `{"outbounds": [{"protocol": "vless", "settings": {"vnext": [{"address": "x.example.com", "port": 443, "users": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811", "encryption": "none"}]}]}}]}`
	one, _, err := ParseServerList([]byte(x))
	if err != nil || len(one) != 1 || one[0].Host != "x.example.com" {
		t.Errorf("Xray JSON: %v %+v", err, one)
	}
	// Only groups: no servers.
	if _, _, err := ParseServerList([]byte(`{"outbounds": [{"type": "direct", "tag": "d"}]}`)); err == nil || !strings.Contains(err.Error(), "no servers") {
		t.Errorf("no servers: %v", err)
	}
}
