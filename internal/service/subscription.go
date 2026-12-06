package service

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"netro/internal/config"
)

// subscriptionMaxBytes limits what a server subscription may return.
const subscriptionMaxBytes = 4 << 20

// fetchServers downloads a subscription and reads the servers it lists.
func (s *Service) fetchServers(address string) ([]config.Profile, error) {
	ctx, cancel := context.WithTimeout(context.Background(), fetchTimeout)
	defer cancel()
	body, err := s.fetchLimit(ctx, address, subscriptionMaxBytes)
	if err != nil {
		return nil, fmt.Errorf("download the subscription: %w", err)
	}
	profiles, skipped, err := config.ParseServerList(body)
	if err != nil {
		return nil, err
	}
	if skipped > 0 {
		s.log.Warnf("subscription: %d of %d entries cannot be used and were left out", skipped, skipped+len(profiles))
	}
	return profiles, nil
}

// SaveSubscription adds a server subscription when its ID is empty (its
// servers are downloaded at once), otherwise renames it or, when the address
// changed, downloads its servers from the new one.
func (s *Service) SaveSubscription(sub config.Subscription) (config.Subscription, error) {
	sub.Name, sub.URL = strings.TrimSpace(sub.Name), strings.TrimSpace(sub.URL)
	u, err := url.Parse(sub.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return sub, errors.New("the subscription address must start with http:// or https://")
	}
	if sub.Name == "" {
		sub.Name = u.Hostname()
	}

	s.mu.Lock()
	if sub.ID != "" {
		existing := s.cfg.FindSubscription(sub.ID)
		if existing == nil {
			s.mu.Unlock()
			return sub, errors.New("subscription not found")
		}
		if existing.URL == sub.URL { // only renamed
			existing.Name = sub.Name
			sub = *existing
			err := s.save()
			s.mu.Unlock()
			return sub, err
		}
	}
	s.mu.Unlock()

	profiles, err := s.fetchServers(sub.URL)
	if err != nil {
		return sub, err
	}
	return s.putServers(sub, profiles)
}

// UpdateSubscription downloads a subscription's servers again.
func (s *Service) UpdateSubscription(id string) (config.Subscription, error) {
	s.mu.Lock()
	existing := s.cfg.FindSubscription(id)
	if existing == nil {
		s.mu.Unlock()
		return config.Subscription{}, errors.New("subscription not found")
	}
	sub := *existing
	s.mu.Unlock()

	profiles, err := s.fetchServers(sub.URL)
	if err != nil {
		return sub, err
	}
	return s.putServers(sub, profiles)
}

// putServers stores the subscription with the servers just downloaded in
// place of the ones it had. A server that is still listed keeps its ID, so
// it stays selected and a session through it carries on.
func (s *Service) putServers(sub config.Subscription, profiles []config.Profile) (config.Subscription, error) {
	sub.UpdatedAt = time.Now().Unix()

	s.mu.Lock()
	if sub.ID == "" {
		sub.ID = newID()
		s.cfg.Subscriptions = append(s.cfg.Subscriptions, sub)
	} else if existing := s.cfg.FindSubscription(sub.ID); existing != nil {
		*existing = sub
	} else { // deleted while downloading
		s.mu.Unlock()
		return sub, errors.New("subscription not found")
	}
	var old []config.Profile
	kept := make([]config.Profile, 0, len(s.cfg.Profiles)+len(profiles))
	for _, p := range s.cfg.Profiles {
		if p.Sub == sub.ID {
			old = append(old, p)
		} else {
			kept = append(kept, p)
		}
	}
	for _, p := range profiles {
		p.Sub, p.Group = sub.ID, ""
		for i, was := range old {
			if was.ID != "" && config.SameServer(was, p) {
				p.ID, old[i].ID = was.ID, ""
				break
			}
		}
		if p.ID == "" {
			p.ID = newID()
		}
		kept = append(kept, p)
	}
	s.cfg.Profiles = kept
	if s.cfg.Find(s.cfg.ActiveID) == nil {
		s.cfg.ActiveID = kept[len(kept)-len(profiles)].ID // the first of the new ones
	}
	err := s.save()
	s.mu.Unlock()
	if err != nil {
		return sub, fmt.Errorf("save config: %w", err)
	}
	return sub, s.afterServersChanged()
}

// afterServersChanged moves a running session to the selected server when
// the one it uses is no longer there.
func (s *Service) afterServersChanged() error {
	info, running := s.engine.Running()
	if !running {
		return nil
	}
	s.mu.Lock()
	gone := s.cfg.Find(info.Profile.ID) == nil
	none := s.cfg.Find(s.cfg.ActiveID) == nil
	s.mu.Unlock()
	if !gone {
		return nil
	}
	if none {
		return s.Disconnect()
	}
	return s.reconnect()
}

// DeleteSubscription removes a subscription and its servers.
func (s *Service) DeleteSubscription(id string) error {
	s.mu.Lock()
	if s.cfg.FindSubscription(id) == nil {
		s.mu.Unlock()
		return errors.New("subscription not found")
	}
	subs := s.cfg.Subscriptions[:0]
	for _, sub := range s.cfg.Subscriptions {
		if sub.ID != id {
			subs = append(subs, sub)
		}
	}
	s.cfg.Subscriptions = subs
	kept := s.cfg.Profiles[:0]
	for _, p := range s.cfg.Profiles {
		if p.Sub != id {
			kept = append(kept, p)
		}
	}
	s.cfg.Profiles = kept
	if s.cfg.Find(s.cfg.ActiveID) == nil {
		s.cfg.ActiveID = ""
		if len(kept) > 0 {
			s.cfg.ActiveID = kept[0].ID
		}
	}
	err := s.save()
	s.mu.Unlock()
	if err != nil {
		return fmt.Errorf("save config: %w", err)
	}
	return s.afterServersChanged()
}

// RenameGroup gives the servers of a group (those added by hand; a
// subscription is renamed with SaveSubscription) another group name. An
// empty new name puts them into the default group.
func (s *Service) RenameGroup(name, to string) error {
	name, to = strings.TrimSpace(name), strings.TrimSpace(to)
	if name == "" {
		return errors.New("group not found")
	}
	if to == "" {
		to = config.DefaultGroup
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	found := false
	for i := range s.cfg.Profiles {
		if p := &s.cfg.Profiles[i]; p.Sub == "" && p.Group == name {
			p.Group, found = to, true
		}
	}
	if !found {
		return errors.New("group not found")
	}
	return s.save()
}

// DeleteGroup removes a group made by hand, with its servers.
func (s *Service) DeleteGroup(name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("group not found")
	}
	s.mu.Lock()
	kept := s.cfg.Profiles[:0]
	for _, p := range s.cfg.Profiles {
		if p.Sub != "" || p.Group != name {
			kept = append(kept, p)
		}
	}
	found := len(kept) != len(s.cfg.Profiles)
	s.cfg.Profiles = kept
	if s.cfg.Find(s.cfg.ActiveID) == nil {
		s.cfg.ActiveID = ""
		if len(kept) > 0 {
			s.cfg.ActiveID = kept[0].ID
		}
	}
	if !found {
		s.mu.Unlock()
		return errors.New("group not found")
	}
	err := s.save()
	s.mu.Unlock()
	if err != nil {
		return fmt.Errorf("save config: %w", err)
	}
	return s.afterServersChanged()
}
