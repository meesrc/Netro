package xray

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var vmessLink = "vmess://" + base64.StdEncoding.EncodeToString([]byte(
	`{"v":"2","ps":"vm node","add":"vm.example.com","port":"443","id":"b831381d-6324-4d53-ad4f-8cda48b30811","aid":"0","scy":"auto","net":"ws","type":"none","host":"cdn.example.com","path":"/ray","tls":"tls","sni":"cdn.example.com"}`))

// sampleLinks are share links as clients export them, one per shape.
var sampleLinks = map[string]string{
	"vless reality":  "vless://b831381d-6324-4d53-ad4f-8cda48b30811@203.0.113.7:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.example.com&fp=chrome&pbk=7xhH4b_VkliBxGulljcyPOH-bYUA2dl-XAdZAsfhk04&sid=6ba85179e30d4fc2&type=tcp&headerType=none#Tokyo%20%F0%9F%87%AF%F0%9F%87%B5",
	"vless ws tls":   "vless://b831381d-6324-4d53-ad4f-8cda48b30811@edge.example.com:8443?encryption=none&security=tls&sni=edge.example.com&alpn=h2%2Chttp%2F1.1&type=ws&host=edge.example.com&path=%2Fws%3Fed%3D2048#ws",
	"vless grpc":     "vless://b831381d-6324-4d53-ad4f-8cda48b30811@[2001:db8::7]:443?security=tls&sni=g.example.com&type=grpc&serviceName=svc&mode=multi#g",
	"vless xhttp":    "vless://b831381d-6324-4d53-ad4f-8cda48b30811@x.example.com:443?security=tls&sni=x.example.com&type=xhttp&path=%2Fx&mode=auto#x",
	"trojan":         "trojan://pass%40word@t.example.com:443?sni=t.example.com#tr",
	"trojan ws":      "trojan://secret@t2.example.com:443?security=tls&type=ws&path=%2Ft&host=t2.example.com#tr2",
	"vmess":          vmessLink,
	"ss sip002":      "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:p@ss:word")) + "@198.51.100.9:8388#ss%20one",
	"ss legacy":      "ss://" + base64.StdEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:secret@ss.example.com:8389")) + "#old",
	"ss 2022":        "ss://2022-blake3-aes-128-gcm:" + url.QueryEscape("MTIzNDU2Nzg5MDEyMzQ1Ng==") + "@198.51.100.10:8390#new",
	"hysteria2":      "hysteria2://hy-auth-pw@hy.example.com:8443/?sni=hy-sni.example.com&obfs=salamander&obfs-password=obfs-pw&pinSHA256=" + strings.Repeat("AB:", 31) + "AB#hy",
	"hy2 plain":      "hy2://user:pw@198.51.100.20:443#hy2",
	"wireguard":      "wireguard://" + url.QueryEscape("YNXtAzepDqRv9H52osJVDQnznT5AM11eCK3ESpwSt04=") + "@wg.example.com:51820?publickey=" + url.QueryEscape("bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=") + "&address=10.0.0.2%2F32%2Cfd00%3A%3A2%2F128&reserved=1,2,3&mtu=1380#wg",
	"vless options":  "vless://b831381d-6324-4d53-ad4f-8cda48b30811@opt.example.com:443?security=tls&sni=opt-sni.example.com&alpn=h2%2Chttp%2F1.1&pcs=" + strings.Repeat("ab", 32) + "&vcn=vcn.example.com&type=grpc&serviceName=svcname&mode=multi&authority=auth.example.com#opt",
	"vless tcp http": "vless://b831381d-6324-4d53-ad4f-8cda48b30811@th.example.com:443?security=tls&type=tcp&headerType=http&host=fake.example.com&path=%2Ftp#th",
	"vless kcp":      "vless://b831381d-6324-4d53-ad4f-8cda48b30811@kcp.example.com:443?security=tls&type=kcp&mtu=1300&tti=40#kcp",
}

// understood lists, for some of the links, text that must show up in the
// core's own account of the configuration (xray convert pb -debug): being
// accepted is not enough, the core ignores fields it does not know.
var understood = map[string][]string{
	"vless reality":  {"203.0.113.7", "xtls-rprx-vision", "www.example.com", "chrome"},
	"vless ws tls":   {"edge.example.com", `"/ws"`, `"ed": 2048`, `"h2"`},
	"vless grpc":     {"svc", "g.example.com"},
	"vless xhttp":    {"/x", "x.example.com"},
	"trojan":         {"t.example.com", "pass@word"},
	"trojan ws":      {"/t", "t2.example.com", "secret"},
	"vmess":          {"vm.example.com", "/ray", "cdn.example.com"},
	"ss sip002":      {"198.51.100.9", "p@ss:word", "AES_256_GCM"},
	"ss legacy":      {"ss.example.com", "CHACHA20"},
	"ss 2022":        {"198.51.100.10", "MTIzNDU2Nzg5MDEyMzQ1Ng=="},
	"hysteria2":      {"hy.example.com", "hy-sni.example.com", "hy-auth-pw", "obfs-pw", `"hysteria"`},
	"hy2 plain":      {"198.51.100.20", "user:pw"},
	"wireguard":      {"wg.example.com:51820", "10.0.0.2/32", "1380"},
	"vless options":  {"opt-sni.example.com", "vcn.example.com", "svcname", "auth.example.com", `"multiMode": true`},
	"vless tcp http": {"fake.example.com", "/tp"},
	"vless kcp":      {"kcp.example.com", "1300", `"mkcp"`},
}

func TestParseLinks(t *testing.T) {
	want := map[string]struct {
		name, host string
		port       int
	}{
		"vless reality":  {"Tokyo \U0001F1EF\U0001F1F5", "203.0.113.7", 443},
		"vless ws tls":   {"ws", "edge.example.com", 8443},
		"vless grpc":     {"g", "2001:db8::7", 443},
		"vless xhttp":    {"x", "x.example.com", 443},
		"trojan":         {"tr", "t.example.com", 443},
		"trojan ws":      {"tr2", "t2.example.com", 443},
		"vmess":          {"vm node", "vm.example.com", 443},
		"ss sip002":      {"ss one", "198.51.100.9", 8388},
		"ss legacy":      {"old", "ss.example.com", 8389},
		"ss 2022":        {"new", "198.51.100.10", 8390},
		"hysteria2":      {"hy", "hy.example.com", 8443},
		"hy2 plain":      {"hy2", "198.51.100.20", 443},
		"wireguard":      {"wg", "wg.example.com", 51820},
		"vless options":  {"opt", "opt.example.com", 443},
		"vless tcp http": {"th", "th.example.com", 443},
		"vless kcp":      {"kcp", "kcp.example.com", 443},
	}
	for label, link := range sampleLinks {
		o, err := Parse(link)
		if err != nil {
			t.Errorf("%s: %v", label, err)
			continue
		}
		w := want[label]
		if o.Name != w.name || o.Host != w.host || o.Port != w.port || len(o.Servers) != 1 {
			t.Errorf("%s: got %q %s:%d %v", label, o.Name, o.Host, o.Port, o.Servers)
		}
	}

	find := func(link string, path ...string) any {
		t.Helper()
		o, err := Parse(link)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := o.Config(1080)
		var v any
		_ = json.Unmarshal(raw, &v)
		v = v.(map[string]any)["outbounds"].([]any)[0]
		for _, key := range path {
			switch x := v.(type) {
			case map[string]any:
				v = x[key]
			case []any:
				v = x[0].(map[string]any)[key]
			default:
				return nil
			}
		}
		return v
	}
	checks := []struct {
		link string
		path []string
		want any
	}{
		{"vless reality", []string{"streamSettings", "realitySettings", "publicKey"}, "7xhH4b_VkliBxGulljcyPOH-bYUA2dl-XAdZAsfhk04"},
		{"vless reality", []string{"settings", "vnext", "users", "flow"}, "xtls-rprx-vision"},
		{"vless ws tls", []string{"streamSettings", "wsSettings", "path"}, "/ws?ed=2048"},
		{"vless grpc", []string{"streamSettings", "grpcSettings", "multiMode"}, true},
		{"trojan", []string{"settings", "servers", "password"}, "pass@word"},
		{"trojan", []string{"streamSettings", "security"}, "tls"},
		{"vmess", []string{"streamSettings", "wsSettings", "host"}, "cdn.example.com"},
		{"vmess", []string{"streamSettings", "tlsSettings", "serverName"}, "cdn.example.com"},
		{"ss sip002", []string{"settings", "servers", "password"}, "p@ss:word"},
		{"ss legacy", []string{"settings", "servers", "method"}, "chacha20-ietf-poly1305"},
		{"ss 2022", []string{"settings", "servers", "password"}, "MTIzNDU2Nzg5MDEyMzQ1Ng=="},
	}
	for _, c := range checks {
		if got := find(sampleLinks[c.link], c.path...); got != c.want {
			t.Errorf("%s %v: got %v, want %v", c.link, c.path, got, c.want)
		}
	}

	for _, bad := range []string{"", "hello", "socks5://h:1", "vless://host:443", "vless://id@host", "vmess://!!", "ss://x", "{", `{"a":1}`,
		"vless://id@h:443?type=quic", "vless://id@h:443?type=h2", "vless://id@h:443?type=kcp&seed=x", "vless://id@h:443?type=kcp&headerType=wechat-video",
		"tuic://id:pw@h:443", "hysteria2://pw@h:443?obfs=other", "hysteria2://pw@h:443,5000-6000", "wireguard://key@h:51820", "wireguard://key@h:51820?publickey=k&reserved=1,2", "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:p")) + "@h:1?plugin=obfs"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestParseJSON(t *testing.T) {
	one := `{"protocol":"socks","settings":{"servers":[{"address":"10.0.0.1","port":1080}]}}`
	o, err := Parse(one)
	if err != nil || o.Host != "10.0.0.1" || o.Port != 1080 {
		t.Fatalf("one outbound: %+v, %v", o, err)
	}
	full := `{"log":{"loglevel":"debug"},"inbounds":[{"port":1,"protocol":"http"}],"outbounds":[{"protocol":"vless","settings":{"address":"a.example.com","port":443,"id":"x"}},{"protocol":"freedom"}]}`
	o, err = Parse(full)
	if err != nil || o.Host != "a.example.com" || o.Port != 443 {
		t.Fatalf("configuration: %+v, %v", o, err)
	}
	raw, _ := o.Config(4321)
	var doc struct {
		Log      map[string]any
		Inbounds []struct {
			Listen   string
			Port     int
			Protocol string
		}
		Outbounds []any
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	// Their inbounds are replaced by ours, the rest is kept.
	if len(doc.Inbounds) != 1 || doc.Inbounds[0].Port != 4321 || doc.Inbounds[0].Listen != "127.0.0.1" || doc.Inbounds[0].Protocol != "socks" {
		t.Errorf("inbounds: %+v", doc.Inbounds)
	}
	if len(doc.Outbounds) != 2 || doc.Log["loglevel"] != "debug" {
		t.Errorf("the rest was not kept: %s", raw)
	}
}

func TestSource(t *testing.T) {
	name := asset()
	if name == "" {
		t.Skip("no core for this system")
	}
	for in, want := range map[string]string{
		"":                                   "https://github.com/XTLS/Xray-core/releases/latest/download/" + name,
		"https://github.com/xtls/xray-core":  "https://github.com/xtls/xray-core/releases/latest/download/" + name,
		"https://github.com/XTLS/Xray-core/": "https://github.com/XTLS/Xray-core/releases/latest/download/" + name,
		"https://github.com/XTLS/Xray-core/releases":                     "https://github.com/XTLS/Xray-core/releases/latest/download/" + name,
		"https://github.com/XTLS/Xray-core/releases/latest":              "https://github.com/XTLS/Xray-core/releases/latest/download/" + name,
		"https://github.com/XTLS/Xray-core/releases/tag/v25.1.1":         "https://github.com/XTLS/Xray-core/releases/download/v25.1.1/" + name,
		"https://mirror.example/gh/XTLS/Xray-core/releases/tag/v1.8.24/": "https://mirror.example/gh/XTLS/Xray-core/releases/download/v1.8.24/" + name,
		"https://example.com/files/Xray-custom.zip":                      "https://example.com/files/Xray-custom.zip",
	} {
		if got, err := Source(in); err != nil || got != want {
			t.Errorf("Source(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"xray", "ftp://github.com/XTLS/Xray-core", "http://github.com/XTLS/Xray-core", "http://example.com/files/Xray-custom.zip", "https://github.com/XTLS/Xray-core/releases/edit/v1"} {
		if _, err := Source(bad); err == nil {
			t.Errorf("Source(%q) was accepted", bad)
		}
	}
}

// TestLiveCore downloads the real core and runs it. Opt-in:
//
//	NETRO_TEST_XRAY=socks5://host:port go test -run TestLiveCore -v ./internal/xray
//
// The address is a SOCKS5 server: the download goes through it, and so does
// the traffic of the core that is started. NETRO_TEST_XRAY_SOURCE picks a
// release as the setting would.
func TestLiveCore(t *testing.T) {
	proxy := os.Getenv("NETRO_TEST_XRAY")
	if proxy == "" {
		t.Skip("set NETRO_TEST_XRAY to a SOCKS5 server (socks5://host:port) to run")
	}
	via, err := url.Parse(proxy)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(via)}}
	fetch := func(ctx context.Context, address string, limit int) ([]byte, error) {
		req, _ := http.NewRequestWithContext(ctx, "GET", address, nil)
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return nil, fmt.Errorf("%s", resp.Status)
		}
		return io.ReadAll(io.LimitReader(resp.Body, int64(limit)))
	}
	dir := t.TempDir()
	source := os.Getenv("NETRO_TEST_XRAY_SOURCE")

	if info := Current(dir); info.Installed || !info.Supported {
		t.Fatalf("before: %+v", info)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	info, err := Install(ctx, dir, source, fetch, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Installed || info.Version == "" || info.UpToDate {
		t.Fatalf("after installing: %+v", info)
	}
	t.Logf("installed version %s", info.Version)
	again, err := Install(ctx, dir, source, fetch, t.Logf)
	if err != nil || !again.UpToDate || again.Version != info.Version {
		t.Errorf("installing again: %+v, %v", again, err)
	}

	// The core itself judges what the links are turned into.
	for label, link := range sampleLinks {
		o, err := Parse(link)
		if err != nil {
			t.Errorf("%s: %v", label, err)
			continue
		}
		config, _ := o.Config(10808)
		cmd := exec.Command(Binary(dir), "run", "-test", "-c", "stdin:")
		cmd.Stdin = bytes.NewReader(config)
		hide(cmd)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s: the core rejects the configuration: %v\n%s\n%s", label, err, out, config)
			continue
		}
		// ... and what it made of it.
		file := filepath.Join(dir, "check.json")
		if err := os.WriteFile(file, config, 0o600); err != nil {
			t.Fatal(err)
		}
		dump := exec.Command(Binary(dir), "convert", "pb", "-debug", file)
		hide(dump)
		seen, _ := dump.Output()
		if len(understood[label]) == 0 {
			t.Errorf("%s: nothing is checked about what the core understood", label)
		}
		for _, want := range understood[label] {
			if !bytes.Contains(seen, []byte(want)) {
				t.Errorf("%s: the core's view of the configuration lacks %q\n%s", label, want, seen)
			}
		}
	}

	// Run it for real, in front of the SOCKS5 server.
	port := via.Port()
	o, err := Parse(fmt.Sprintf(`{"protocol":"socks","settings":{"servers":[{"address":%q,"port":%s}]}}`, via.Hostname(), port))
	if err != nil {
		t.Fatal(err)
	}
	core, err := Start(dir, o, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	local, _ := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", core.Port))
	through := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(local)}, Timeout: 30 * time.Second}
	resp, err := through.Get("https://www.gstatic.com/generate_204")
	if err != nil {
		t.Errorf("a request through the core: %v", err)
	} else {
		resp.Body.Close()
		if resp.StatusCode != 204 {
			t.Errorf("a request through the core: %s", resp.Status)
		}
	}
	// Killed from outside, it comes back on the same port and works again.
	core.kill()
	time.Sleep(300 * time.Millisecond)
	back := false
	for range 100 {
		if conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", core.Port), 200*time.Millisecond); err == nil {
			conn.Close()
			back = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !back {
		t.Error("the core was not started again after it was killed")
	} else if resp, err := through.Get("https://www.gstatic.com/generate_204"); err != nil {
		t.Errorf("a request through the restarted core: %v", err)
	} else {
		resp.Body.Close()
	}
	core.Stop()
	if conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", core.Port), time.Second); err == nil {
		conn.Close()
		t.Error("the core still listens after Stop")
	}

	// A configuration the core cannot use is reported with what it said.
	bad, _ := Parse(`{"protocol":"no-such-protocol","settings":{"servers":[{"address":"h","port":1}]}}`)
	if _, err := Start(dir, bad, func(string, ...any) {}); err == nil || !strings.Contains(err.Error(), "did not accept") {
		t.Errorf("a bad configuration: %v", err)
	} else {
		t.Logf("bad configuration: %v", err)
	}
}

// TestLinksFromFile checks links written by something else (the form in the
// server dialog builds its own, see frontend/js/xray-link.js): each must be
// understood here and accepted by the core. Opt-in:
//
//	NETRO_TEST_LINKS=links.json NETRO_TEST_XRAY_CORE=folder-with-the-core go test -run TestLinksFromFile -v ./internal/xray
func TestLinksFromFile(t *testing.T) {
	file, dir := os.Getenv("NETRO_TEST_LINKS"), os.Getenv("NETRO_TEST_XRAY_CORE")
	if file == "" || dir == "" {
		t.Skip("set NETRO_TEST_LINKS to a JSON list of links and NETRO_TEST_XRAY_CORE to a folder with the core")
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var links []string
	if err := json.Unmarshal(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")), &links); err != nil {
		t.Fatal(err)
	}
	for _, link := range links {
		o, err := Parse(link)
		if err != nil {
			t.Errorf("%s: %v", link, err)
			continue
		}
		config, _ := o.Config(10808)
		cmd := exec.Command(Binary(dir), "run", "-test", "-c", "stdin:")
		cmd.Stdin = bytes.NewReader(config)
		hide(cmd)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("the core rejects %s: %v\n%s\n%s", link, err, out, config)
			continue
		}
		t.Logf("ok  %s:%d  %.60s", o.Host, o.Port, link)
	}
}

// Of a whole configuration (it may come from a subscription) only what
// reaches the servers is run: no ports of its own, no way into this
// machine's network, no files written.
func TestConfigKeepsOnlyWhatIsSafe(t *testing.T) {
	full := `{
		"log": {"loglevel": "debug", "access": "/tmp/netro-access.log", "error": "/tmp/netro-error.log"},
		"api": {"tag": "api", "listen": "0.0.0.0:10085", "services": ["HandlerService"]},
		"metrics": {"tag": "metrics", "listen": "0.0.0.0:11111"},
		"reverse": {"bridges": [{"tag": "bridge", "domain": "r.example.com"}]},
		"stats": {},
		"somethingNew": {"listen": "0.0.0.0:1"},
		"routing": {"rules": [{"type": "field", "outboundTag": "direct", "ip": ["geoip:private"]}]},
		"dns": {"servers": ["1.1.1.1"]},
		"outbounds": [{"protocol": "vless", "settings": {"address": "a.example.com", "port": 443, "id": "x"}}, {"tag": "direct", "protocol": "freedom"}]
	}`
	o, err := Parse(full)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := o.Config(4321)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, gone := range []string{"api", "metrics", "reverse", "stats", "somethingNew"} {
		if _, ok := doc[gone]; ok {
			t.Errorf("%q was kept: %s", gone, raw)
		}
	}
	for _, kept := range []string{"routing", "dns", "outbounds", "inbounds"} {
		if _, ok := doc[kept]; !ok {
			t.Errorf("%q was left out: %s", kept, raw)
		}
	}
	log, _ := doc["log"].(map[string]any)
	if log["loglevel"] != "debug" || log["access"] != "none" || log["error"] != nil {
		t.Errorf("log: %v", log)
	}
}
