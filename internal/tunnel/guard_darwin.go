//go:build darwin

package tunnel

// macOS keeps a socket that is bound to an adapter's address on that
// adapter (scoped routing), so such a socket may go around the TUN device;
// browsers bind WebRTC sockets that way. The guard refuses, with pf, new
// connections to the internet over any other interface than the device,
// except for programs run as root: Netro itself and the Xray core it starts.
//
// pf rules do not go away with the process that loaded them. The guard
// therefore notes in a state file (in data/) that rules are in force and
// which pf token it holds; RecoverGuard, called at start-up, removes what a
// crashed run left behind.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"netro/internal/logx"
)

const pfctlPath = "/sbin/pfctl"

type guard struct {
	token string
	state string
}

// guardState is the content of the state file.
type guardState struct {
	Token string `json:"token,omitempty"`
}

// pfctl runs pfctl with stdin as its input and returns what it wrote to
// standard output and standard error.
func pfctl(stdin string, args ...string) (stdout, stderr string, err error) {
	cmd := exec.Command(pfctlPath, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err = cmd.Run()
	if err != nil {
		err = fmt.Errorf("pfctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(errOut.String()))
	}
	return out.String(), errOut.String(), err
}

func startGuard(ifName string, opts Options) (*guard, error) {
	g, err := installGuard(ifName, opts.GuardState)
	if err != nil {
		return nil, fmt.Errorf("block traffic around the tunnel (turn off strict routing to connect without it): %w", err)
	}
	return g, nil
}

func installGuard(ifName, state string) (*guard, error) {
	if err := pfReady(); err != nil {
		return nil, err
	}
	g := &guard{state: state}
	// Noted before anything is loaded, so that a crash at any point from
	// here on is cleaned up at the next start.
	if err := g.save(); err != nil {
		return nil, err
	}
	if _, _, err := pfctl(pfGuardRules(ifName), "-a", pfAnchor, "-f", "-"); err != nil {
		g.Close()
		return nil, err
	}
	stdout, stderr, err := pfctl("", "-E")
	token, ok := pfToken(stdout + stderr)
	if err != nil || !ok {
		g.Close()
		if err == nil {
			err = fmt.Errorf("pfctl -E gave no token: %s", strings.TrimSpace(stdout+stderr))
		}
		return nil, err
	}
	g.token = token
	if err := g.save(); err != nil {
		g.Close()
		return nil, err
	}
	return g, nil
}

// pfReady makes sure that rules in our anchor take effect: the ruleset in
// force must evaluate the anchors below com.apple, as /etc/pf.conf does.
func pfReady() error {
	const want = `anchor "com.apple/*"`
	rules, _, err := pfctl("", "-s", "rules")
	if err != nil {
		return err
	}
	if strings.Contains(rules, want) {
		return nil
	}
	if strings.TrimSpace(rules) != "" {
		// Somebody loaded a ruleset of their own; replacing it is not ours
		// to do.
		return errors.New(`the pf ruleset in force does not include the "com.apple/*" anchor`)
	}
	// Nothing is loaded: load the system's own configuration, which is what
	// macOS itself would load.
	if _, _, err := pfctl("", "-f", "/etc/pf.conf"); err != nil {
		return err
	}
	if rules, _, err = pfctl("", "-s", "rules"); err != nil {
		return err
	}
	if !strings.Contains(rules, want) {
		return errors.New(`/etc/pf.conf does not include the "com.apple/*" anchor`)
	}
	return nil
}

func (g *guard) save() error {
	if g.state == "" {
		return nil
	}
	data, err := json.Marshal(guardState{Token: g.token})
	if err != nil {
		return err
	}
	return os.WriteFile(g.state, data, 0o600)
}

// Close removes the rules and gives back the token, which turns pf off
// again unless somebody else holds one too.
func (g *guard) Close() error {
	if g == nil {
		return nil
	}
	err := removeGuard(g.token)
	if err == nil && g.state != "" {
		_ = os.Remove(g.state)
	}
	return err
}

// removeGuard empties our anchor and releases token (if any). Only the
// anchor's rules and tables are flushed: flushing states would be global.
func removeGuard(token string) error {
	var errs []error
	if _, _, err := pfctl("", "-a", pfAnchor, "-F", "rules"); err != nil {
		errs = append(errs, err)
	}
	if _, _, err := pfctl("", "-a", pfAnchor, "-F", "Tables"); err != nil {
		errs = append(errs, err)
	}
	if token != "" {
		if _, _, err := pfctl("", "-X", token); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// RecoverGuard removes the rules of a run that ended without taking them
// down (a crash, a kill), as recorded in the state file. Without this the
// machine would stay cut off from the internet, the TUN device being gone.
func RecoverGuard(state string, log *logx.Log) {
	if state == "" {
		return
	}
	data, err := os.ReadFile(state)
	if err != nil {
		return
	}
	var s guardState
	_ = json.Unmarshal(data, &s)
	if err := removeGuard(s.Token); err != nil {
		log.Warnf("could not remove the pf rules left over from a previous run: %v", err)
		return
	}
	_ = os.Remove(state)
	log.Warnf("removed pf rules left over from a previous run")
}
