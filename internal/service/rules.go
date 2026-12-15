package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"netro/internal/config"
	"netro/internal/outbound"
)

const (
	// subscriptionMaxAge is how old a subscription may get before it is
	// downloaded again in the background.
	subscriptionMaxAge = 24 * time.Hour
	subscriptionCheck  = time.Hour
	fetchTimeout       = 40 * time.Second
	fetchMaxBytes      = 16 << 20
	// fetchDirectDial bounds how long the attempt without the proxy may
	// spend connecting. Where the host is blocked that is the step that
	// hangs, and it must leave time for the attempt through the server.
	fetchDirectDial = 8 * time.Second
)

// fileID turns a rule set ID into something that is safe as a file name:
// IDs are made here, but the config file can be edited by hand.
func fileID(id string) string {
	clean := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, id)
	if clean == "" {
		return "_"
	}
	return clean
}

// listPath is where the downloaded text of a subscription is kept. The raw
// text is stored, not the parsed rules, so changing the action for unmarked
// lines does not need another download.
func (s *Service) listPath(id string) string {
	return filepath.Join(filepath.Dir(s.store.Path()), "rules", fileID(id)+".list")
}

// withRules returns the rule set with its rules filled in: as stored for a
// hand-written set, read from the downloaded list for a subscription.
func (s *Service) withRules(rs config.RuleSet) (config.RuleSet, error) {
	if rs.URL == "" {
		return rs, nil
	}
	data, err := os.ReadFile(s.listPath(rs.ID))
	if err != nil {
		return rs, fmt.Errorf("rule subscription %q has not been downloaded yet: %w", rs.Name, err)
	}
	rs.Rules, _ = config.ParseRuleList(string(data), rs.ListAction)
	// What is returned is a plain rule set that carries its rules. Leaving
	// the URL in place would make RuleSet.Validate treat it as a
	// subscription again and empty the rules it was just given.
	rs.URL = ""
	return rs, nil
}

// activeRules returns the selected rule set, ready for the engine.
func (s *Service) activeRules() (config.RuleSet, error) {
	s.mu.Lock()
	rs := s.cfg.FindRuleSet(s.cfg.Settings.RuleID)
	if rs == nil {
		s.mu.Unlock()
		return config.RuleSet{}, errors.New("rule set not found")
	}
	selected := *rs
	// Its own copy: the engine tidies the rules up where they lie.
	selected.Rules = append([]config.Rule{}, rs.Rules...)
	s.mu.Unlock()
	return s.withRules(selected)
}

// applyRules hands the selected rule set to a running session. Rules change
// in place; nothing is disconnected.
func (s *Service) applyRules() error {
	if _, running := s.engine.Running(); !running {
		return nil
	}
	rs, err := s.activeRules()
	if err != nil {
		return err
	}
	return s.engine.UpdateRules(rs)
}

// fetch downloads a subscription. While connected it goes through the
// session (and so through the proxy, according to the rules in force).
// Otherwise it tries directly first and then through the selected server,
// since rule lists are often hosted where a direct connection cannot reach.
func (s *Service) fetch(ctx context.Context, url string) ([]byte, error) {
	return s.fetchLimit(ctx, url, fetchMaxBytes)
}

// noDowngrade follows redirects as http.Client does, but not from https to
// plain http: what was asked for over a secure connection is not then taken
// over one that anybody on the way can change (the Xray core is run).
func noDowngrade(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	if req.URL.Scheme != "https" && slices.ContainsFunc(via, func(r *http.Request) bool { return r.URL.Scheme == "https" }) {
		return fmt.Errorf("refused a redirect from https to %s", req.URL.Redacted())
	}
	return nil
}

// fetchLimit is fetch for downloads with another size limit.
func (s *Service) fetchLimit(ctx context.Context, url string, limit int) ([]byte, error) {
	type dialFunc = func(ctx context.Context, network, address string) (net.Conn, error)
	get := func(dial dialFunc) ([]byte, error) {
		transport := &http.Transport{
			DialContext:           dial,
			Proxy:                 nil, // never the system proxy: while connected that is ourselves
			TLSHandshakeTimeout:   15 * time.Second,
			ResponseHeaderTimeout: 20 * time.Second,
		}
		defer transport.CloseIdleConnections()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "Netro/"+Version)
		resp, err := (&http.Client{Transport: transport, CheckRedirect: noDowngrade}).Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("the server answered %s", resp.Status)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
		if err != nil {
			return nil, err
		}
		if len(body) > limit {
			return nil, fmt.Errorf("the download is larger than %d MB", limit>>20)
		}
		return body, nil
	}

	if _, running := s.engine.Running(); running {
		return get(s.engine.DialContext)
	}
	body, err := get((&net.Dialer{Timeout: fetchDirectDial}).DialContext)
	if err == nil {
		return body, nil
	}
	s.mu.Lock()
	profile := s.cfg.Find(s.cfg.ActiveID)
	var p config.Profile
	if profile != nil {
		p = *profile
	}
	s.mu.Unlock()
	if profile == nil || ctx.Err() != nil {
		return nil, err
	}
	proxy, perr := outbound.New(p, "", nil)
	if perr != nil {
		return nil, err
	}
	if body, perr := get(proxy.DialContext); perr == nil {
		return body, nil
	}
	return nil, err // the direct error is the one worth reporting
}

// download fetches a subscription and stores it. It returns the number of
// usable rules.
func (s *Service) download(rs config.RuleSet) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), fetchTimeout)
	defer cancel()
	body, err := s.fetch(ctx, rs.URL)
	if err != nil {
		return 0, fmt.Errorf("download rule list: %w", err)
	}
	rules, skipped := config.ParseRuleList(string(body), rs.ListAction)
	if len(rules) == 0 {
		return 0, errors.New("the address does not contain a rule list this app understands")
	}
	path := s.listPath(rs.ID)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return 0, err
	}
	// A name of its own: a manual update and the background one may run at
	// the same time for the same list.
	tmp, err := os.CreateTemp(filepath.Dir(path), fileID(rs.ID)+".*.tmp")
	if err != nil {
		return 0, err
	}
	_, err = tmp.Write(body)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
		return 0, err
	}
	if skipped > 0 {
		s.log.Infof("rule subscription %q: %d rules, %d unsupported lines skipped", rs.Name, len(rules), skipped)
	} else {
		s.log.Infof("rule subscription %q: %d rules", rs.Name, len(rules))
	}
	return len(rules), nil
}

// SaveRuleSet creates the rule set when its ID is empty, otherwise updates
// it. A set with a URL is a subscription and is downloaded right away when
// it is new or its address changed. Built-in rule sets cannot be changed.
func (s *Service) SaveRuleSet(rs config.RuleSet) (config.RuleSet, error) {
	if config.IsBuiltinRule(rs.ID) {
		return rs, errors.New("built-in rules cannot be edited")
	}
	rs.Builtin = false
	if err := rs.Validate(); err != nil {
		return rs, err
	}

	s.mu.Lock()
	var previous config.RuleSet
	if rs.ID == "" {
		rs.ID = newID()
	} else if existing := s.cfg.FindRuleSet(rs.ID); existing != nil {
		previous = *existing
	} else {
		s.mu.Unlock()
		return rs, errors.New("rule set not found")
	}
	s.mu.Unlock()

	if rs.URL != "" {
		rs.Count, rs.UpdatedAt = previous.Count, previous.UpdatedAt
		_, statErr := os.Stat(s.listPath(rs.ID))
		if rs.URL != previous.URL || statErr != nil {
			// Nothing is saved unless the address actually works.
			count, err := s.download(rs)
			if err != nil {
				return rs, err
			}
			rs.Count, rs.UpdatedAt = count, time.Now().Unix()
		} else if rs.ListAction != previous.ListAction {
			if loaded, err := s.withRules(rs); err == nil {
				rs.Count = len(loaded.Rules)
			}
		}
	} else {
		_ = os.Remove(s.listPath(rs.ID))
	}

	s.mu.Lock()
	if existing := s.cfg.FindRuleSet(rs.ID); existing != nil {
		*existing = rs
	} else {
		s.cfg.RuleSets = append(s.cfg.RuleSets, rs)
	}
	inUse := s.cfg.Settings.RuleID == rs.ID
	err := s.save()
	s.mu.Unlock()
	if err != nil {
		if previous.ID == "" {
			_ = os.Remove(s.listPath(rs.ID)) // downloaded for a set that was not kept
		}
		return rs, fmt.Errorf("save config: %w", err)
	}
	if inUse {
		return rs, s.applyRules()
	}
	return rs, nil
}

// UpdateRuleSet downloads a subscription again.
func (s *Service) UpdateRuleSet(id string) (config.RuleSet, error) {
	s.mu.Lock()
	existing := s.cfg.FindRuleSet(id)
	if existing == nil || existing.URL == "" {
		s.mu.Unlock()
		return config.RuleSet{}, errors.New("not a rule subscription")
	}
	rs := *existing
	s.mu.Unlock()

	count, err := s.download(rs)
	if err != nil {
		return rs, err
	}

	s.mu.Lock()
	existing = s.cfg.FindRuleSet(id)
	if existing == nil { // deleted while downloading
		s.mu.Unlock()
		_ = os.Remove(s.listPath(id))
		return rs, errors.New("rule set not found")
	}
	existing.Count, existing.UpdatedAt = count, time.Now().Unix()
	rs = *existing
	inUse := s.cfg.Settings.RuleID == id
	err = s.save()
	s.mu.Unlock()
	if err != nil {
		return rs, err
	}
	if inUse {
		return rs, s.applyRules()
	}
	return rs, nil
}

// DeleteRuleSet removes a rule set that is not built in. If it was the
// selected one, config.FallbackRule takes over.
func (s *Service) DeleteRuleSet(id string) error {
	if config.IsBuiltinRule(id) {
		return errors.New("built-in rules cannot be deleted")
	}
	s.mu.Lock()
	kept := s.cfg.RuleSets[:0]
	for _, rs := range s.cfg.RuleSets {
		if rs.ID != id {
			kept = append(kept, rs)
		}
	}
	s.cfg.RuleSets = kept
	wasActive := s.cfg.Settings.RuleID == id
	if wasActive {
		s.cfg.Settings.RuleID = s.cfg.FallbackRule()
	}
	err := s.save()
	s.mu.Unlock()
	_ = os.Remove(s.listPath(id))
	if err != nil {
		return err
	}
	if wasActive {
		return s.applyRules()
	}
	return nil
}

// refreshSubscriptions keeps subscriptions current in the background.
func (s *Service) refreshSubscriptions() {
	check := func() {
		s.mu.Lock()
		var due []config.RuleSet
		cutoff := time.Now().Add(-subscriptionMaxAge).Unix()
		for _, rs := range s.cfg.RuleSets {
			if rs.URL != "" && rs.UpdatedAt < cutoff {
				due = append(due, rs)
			}
		}
		s.mu.Unlock()
		changed := false
		for _, rs := range due {
			if _, err := s.UpdateRuleSet(rs.ID); err != nil {
				s.log.Warnf("update rule subscription %q: %v", rs.Name, err)
				continue
			}
			changed = true
		}
		if changed {
			s.Emit(EventConfig, nil) // the rule list shows counts and dates
		}
	}

	// Not at the very start: the user may be about to connect, and the
	// download is more likely to succeed through the proxy.
	first := time.NewTimer(20 * time.Second)
	defer first.Stop()
	ticker := time.NewTicker(subscriptionCheck)
	defer ticker.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-first.C:
			check()
		case <-ticker.C:
			check()
		}
	}
}
