package sysproxy

import (
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// macOS keeps proxy settings per network service ("Wi-Fi", "Ethernet", ...),
// so every enabled service is updated.

func networksetup(args ...string) (string, error) {
	out, err := exec.Command("networksetup", args...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("networksetup %s: %w: %s", args[0], err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func services() ([]string, error) {
	out, err := networksetup("-listallnetworkservices")
	if err != nil {
		return nil, err
	}
	var list []string
	for i, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		// The first line is a legend; a leading "*" marks a disabled service.
		if i == 0 || line == "" || strings.HasPrefix(line, "*") {
			continue
		}
		list = append(list, line)
	}
	if len(list) == 0 {
		return nil, errors.New("no enabled network service found")
	}
	return list, nil
}

func set(s Settings) error {
	list, err := services()
	if err != nil {
		return err
	}
	bypass := s.Bypass
	if len(bypass) == 0 {
		bypass = []string{"Empty"}
	}
	var errs []error
	for _, svc := range list {
		for _, kind := range []string{"-setwebproxy", "-setsecurewebproxy", "-setsocksfirewallproxy"} {
			if _, err := networksetup(kind, svc, s.Host, s.port()); err != nil {
				errs = append(errs, err)
			}
		}
		if _, err := networksetup(append([]string{"-setproxybypassdomains", svc}, bypass...)...); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func unset() error {
	list, err := services()
	if err != nil {
		return err
	}
	var errs []error
	for _, svc := range list {
		for _, kind := range []string{"-setwebproxystate", "-setsecurewebproxystate", "-setsocksfirewallproxystate"} {
			if _, err := networksetup(kind, svc, "off"); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

func ownedBy(host string, port int) bool {
	list, err := services()
	if err != nil {
		return false
	}
	for _, svc := range list {
		out, err := networksetup("-getwebproxy", svc)
		if err != nil {
			continue
		}
		if strings.Contains(out, "Enabled: Yes") &&
			strings.Contains(out, "Server: "+host+"\n") &&
			strings.Contains(out, "Port: "+Settings{Port: port}.port()+"\n") {
			return true
		}
	}
	return false
}

// The three kinds of proxy set changes, by the middle of their option names
// (-getwebproxy, -setwebproxy, -setwebproxystate).
var proxyKinds = []string{"webproxy", "securewebproxy", "socksfirewallproxy"}

type savedService struct {
	Proxies map[string]savedProxy `json:"proxies"`
	// Bypass is nil when the list could not be read, and is then left alone.
	Bypass []string `json:"bypass"`
}

func snapshot(next Settings) string {
	list, err := services()
	if err != nil {
		return ""
	}
	all := map[string]savedService{}
	for _, svc := range list {
		s := savedService{Proxies: map[string]savedProxy{}}
		for _, kind := range proxyKinds {
			out, err := networksetup("-get"+kind, svc)
			if err != nil {
				continue
			}
			p := parseProxy(out)
			// Our own address, left behind by a run that did not get to
			// clean up, is not something to go back to.
			if p.Server == next.Host && p.Port == next.port() {
				p.Enabled = false
			}
			s.Proxies[kind] = p
		}
		if out, err := networksetup("-getproxybypassdomains", svc); err == nil {
			s.Bypass = parseBypass(out)
		}
		all[svc] = s
	}
	out, err := json.Marshal(all)
	if err != nil {
		return ""
	}
	return string(out)
}

func restore(text string) error {
	var all map[string]savedService
	if err := json.Unmarshal([]byte(text), &all); err != nil {
		return unset()
	}
	// Off first, everywhere, including services that have appeared since:
	// whatever fails below, traffic must not keep going to a port nobody
	// listens on any more.
	offErr := unset()
	var errs []error
	for svc, s := range all {
		for kind, p := range s.Proxies {
			if p.Server == "" {
				continue // there was none; it is off now
			}
			port := p.Port
			if port == "" {
				port = "0"
			}
			// Setting the server also switches the proxy on, hence the state
			// afterwards in both cases.
			if _, err := networksetup("-set"+kind, svc, p.Server, port); err != nil {
				errs = append(errs, err)
				continue
			}
			state := "off"
			if p.Enabled {
				state = "on"
			}
			if _, err := networksetup("-set"+kind+"state", svc, state); err != nil {
				errs = append(errs, err)
			}
		}
		if s.Bypass != nil {
			domains := s.Bypass
			if len(domains) == 0 {
				domains = []string{"Empty"}
			}
			if _, err := networksetup(append([]string{"-setproxybypassdomains", svc}, domains...)...); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return offErr
}
