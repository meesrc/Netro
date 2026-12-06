package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"netro/internal/geo"
)

// The geoip / geosite data comes with the app and can be replaced by a newer
// copy made from the same public sources (see geo.BuildIP, geo.BuildSites).
// data/geo always holds the copy in use: the one that came with the app is
// written there on start, a downloaded one replaces it.

const (
	// geoFetchTimeout bounds one download attempt; several addresses may be
	// tried for each of the two files.
	geoFetchTimeout = 75 * time.Second
	// geoMaxAge is how old the data may get before the automatic update,
	// when switched on, replaces it.
	geoMaxAge = 7 * 24 * time.Hour
	// geoRetry spaces out automatic attempts after a failure.
	geoRetry = 6 * time.Hour
	geoCheck = time.Hour
)

// The addresses tried, in order, when the user has not set one: the origin
// first, then its mirrors. Variables so that tests can point them at a local
// server.
var (
	geoIPURLs   = append([]string{geo.IPSourceURL}, geo.IPMirrorURLs...)
	geoSiteURLs = append([]string{geo.SiteSourceURL}, geo.SiteMirrorURLs...)
)

// fetchGeo downloads one of the two source files and converts it. With a
// custom address only that one is used: someone who names a source wants
// that source, not a silent substitute. Otherwise the candidates are tried
// in turn; a download that does not convert (an error page, a truncated or
// damaged copy) counts as a failure too, so a bad mirror is skipped.
func (s *Service) fetchGeo(what, custom string, candidates []string, build func([]byte) ([]byte, error)) ([]byte, error) {
	if custom != "" {
		u, err := url.Parse(custom)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, fmt.Errorf("%s: the address %q is not an http(s) address", what, custom)
		}
		candidates = []string{custom}
	}
	var firstErr error
	for i, address := range candidates {
		ctx, cancel := context.WithTimeout(context.Background(), geoFetchTimeout)
		raw, err := s.fetch(ctx, address)
		cancel()
		var out []byte
		if err == nil {
			out, err = build(raw)
		}
		if err == nil {
			if i > 0 {
				s.log.Infof("geo data: %s downloaded from the mirror %s", what, hostOf(address))
			}
			return out, nil
		}
		err = fmt.Errorf("%s from %s: %w", what, hostOf(address), err)
		if firstErr == nil {
			firstErr = err
		}
		if i < len(candidates)-1 {
			s.log.Warnf("geo data: %v; trying the next address", err)
		}
		select {
		case <-s.stop:
			return nil, firstErr
		default:
		}
	}
	if len(candidates) > 1 {
		return nil, fmt.Errorf("%w (the %d mirrors failed as well)", firstErr, len(candidates)-1)
	}
	return nil, firstErr
}

func hostOf(address string) string {
	if u, err := url.Parse(address); err == nil && u.Host != "" {
		return u.Host
	}
	return address
}

func (s *Service) geoPaths() (ip, sites string) {
	dir := filepath.Join(filepath.Dir(s.store.Path()), "geo")
	return filepath.Join(dir, "cn.txt"), filepath.Join(dir, "sites.txt.gz")
}

// loadGeoData makes data/geo and the data in use agree. A usable downloaded
// copy found there is switched to; otherwise (first start, files removed or
// damaged, or an upgrade that carries newer data than was downloaded) the
// copy that came with the app is written there and stays in use.
func (s *Service) loadGeoData() {
	ipPath, sitesPath := s.geoPaths()
	builtinIP, builtinSites := geo.EmbeddedFiles()
	ip, errIP := os.ReadFile(ipPath)
	sites, errSites := os.ReadFile(sitesPath)
	if errIP == nil && errSites == nil {
		if bytes.Equal(ip, builtinIP) && bytes.Equal(sites, builtinSites) {
			return // the copy that came with the app, already in place
		}
		info, err := geo.Check(ip, sites)
		if err == nil {
			if builtin := geo.Embedded(); info.IPDate < builtin.IPDate || info.SiteDate < builtin.SiteDate {
				s.log.Infof("the geo data that comes with this version (%s) is newer than the copy in the data folder (%s) and replaces it", builtin.SiteDate, info.SiteDate)
			} else if err = geo.Use(ip, sites); err == nil {
				return
			}
		}
		if err != nil {
			s.log.Warnf("replacing the geo data in the data folder: %v", err)
		}
	}
	// Not being able to write (a read-only folder) costs nothing but the
	// files: the same data is in the program.
	if err := s.writeGeoData(builtinIP, builtinSites); err != nil {
		s.log.Warnf("writing the geo data to the data folder: %v", err)
	}
}

func (s *Service) writeGeoData(ip, sites []byte) error {
	ipPath, sitesPath := s.geoPaths()
	if err := os.MkdirAll(filepath.Dir(ipPath), 0o700); err != nil {
		return err
	}
	if err := replaceFile(ipPath, ip); err != nil {
		return err
	}
	return replaceFile(sitesPath, sites)
}

// GetGeoData describes the geoip / geosite data in use.
func (s *Service) GetGeoData() geo.Info { return geo.Current() }

// UpdateGeoData downloads the sources of the geoip / geosite data, converts
// them and switches to the result. A running session picks it up without
// reconnecting. On failure the data in use stays as it is.
func (s *Service) UpdateGeoData() (geo.Info, error) {
	if !s.geoUpdating.CompareAndSwap(false, true) {
		return geo.Current(), errors.New("an update is already running")
	}
	defer s.geoUpdating.Store(false)

	s.mu.Lock()
	customIP, customSite := s.cfg.Settings.GeoIPURL, s.cfg.Settings.GeoSiteURL
	s.mu.Unlock()
	now := time.Now()

	ip, err := s.fetchGeo("IP ranges", customIP, geoIPURLs, func(raw []byte) ([]byte, error) { return geo.BuildIP(raw, now) })
	if err != nil {
		return geo.Current(), err
	}
	sites, err := s.fetchGeo("domain lists", customSite, geoSiteURLs, func(raw []byte) ([]byte, error) { return geo.BuildSites(raw, now) })
	if err != nil {
		return geo.Current(), err
	}
	if _, err := geo.Check(ip, sites); err != nil {
		return geo.Current(), err
	}

	// On disk first: what is in use and what the next start loads must not
	// drift apart.
	if err := s.writeGeoData(ip, sites); err != nil {
		return geo.Current(), err
	}
	if err := geo.Use(ip, sites); err != nil {
		return geo.Current(), err
	}
	info := geo.Current()
	s.log.Infof("geo data updated: IP ranges %s, domain lists %s", info.IPDate, info.SiteDate)
	// The rules in force were compiled against the old data.
	if err := s.applyRules(); err != nil {
		return info, err
	}
	return info, nil
}

func replaceFile(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// geoDataAge is how long ago the older of the two data files was generated.
func geoDataAge(info geo.Info, now time.Time) time.Duration {
	oldest := min(info.IPDate, info.SiteDate)
	t, err := time.Parse(time.DateOnly, oldest)
	if err != nil {
		return geoMaxAge // unknown counts as due
	}
	return now.Sub(t)
}

// refreshGeoData updates the data in the background when the user has
// switched that on.
func (s *Service) refreshGeoData() {
	var lastAttempt time.Time
	check := func() {
		s.mu.Lock()
		enabled := s.cfg.Settings.GeoAutoUpdate
		s.mu.Unlock()
		now := time.Now()
		if !enabled || geoDataAge(geo.Current(), now) < geoMaxAge || now.Sub(lastAttempt) < geoRetry {
			return
		}
		lastAttempt = now
		if _, err := s.UpdateGeoData(); err != nil {
			s.log.Warnf("automatic geo data update: %v", err)
			return
		}
		s.Emit(EventConfig, nil) // the settings page shows the data's date
	}

	// Like subscriptions: not at the very start, the download is more
	// likely to succeed once the user has connected.
	first := time.NewTimer(40 * time.Second)
	defer first.Stop()
	ticker := time.NewTicker(geoCheck)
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
