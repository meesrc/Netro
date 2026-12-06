package sysproxy

import "strings"

// Reading what macOS's networksetup prints. No build tag, so that the tests
// run on every system.

type savedProxy struct {
	Enabled bool   `json:"enabled"`
	Server  string `json:"server"`
	Port    string `json:"port"`
}

// parseProxy reads the output of "networksetup -getwebproxy <service>":
//
//	Enabled: No
//	Server: proxy.example.com
//	Port: 8080
//	Authenticated Proxy Enabled: 0
func parseProxy(out string) savedProxy {
	var p savedProxy
	for _, line := range strings.Split(out, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch key {
		case "Enabled":
			p.Enabled = value == "Yes"
		case "Server":
			p.Server = value
		case "Port":
			p.Port = value
		}
	}
	return p
}

// parseBypass reads the output of "networksetup -getproxybypassdomains":
// one domain per line, or a sentence saying that there are none.
func parseBypass(out string) []string {
	list := []string{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.Contains(line, " ") {
			return []string{} // "There aren't any bypass domains set on Wi-Fi."
		}
		list = append(list, line)
	}
	return list
}
