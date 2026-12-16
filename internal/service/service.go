// Package service is the API the frontend calls. The frontend invokes the
// exported methods of Service by name (see frontend/js/api.js), so renaming
// or removing one must be mirrored there. Keep signatures simple and JSON
// friendly.
package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"

	"netro/internal/config"
	"netro/internal/engine"
	"netro/internal/geo"
	"netro/internal/logx"
	"netro/internal/privilege"
	"netro/internal/process"
	"netro/internal/tunnel"
)

// Event names emitted to the frontend.
const (
	EventStatus = "netro:status"
	EventLog    = "netro:log"
	// EventConfig tells the UI that the configuration changed behind its
	// back (a subscription was updated in the background).
	EventConfig = "netro:config"
)

// Version is the application version shown in the UI. It is overridden at
// build time with -ldflags "-X netro/internal/service.Version=...".
var Version = "0.1.11"

// Status is pushed to the UI once per second and after every state change.
type Status struct {
	Running      bool        `json:"running"`
	Mode         config.Mode `json:"mode"`
	ProfileID    string      `json:"profileId"`
	ProfileName  string      `json:"profileName"`
	ListenAddr   string      `json:"listenAddr"`
	TunName      string      `json:"tunName"`
	StartedAt    int64       `json:"startedAt"` // Unix milliseconds, 0 when idle
	Upload       uint64      `json:"upload"`
	Download     uint64      `json:"download"`
	UploadRate   uint64      `json:"uploadRate"` // bytes per second
	DownloadRate uint64      `json:"downloadRate"`
	Connections  int64       `json:"connections"`
}

// Environment describes the machine and build; it never changes at runtime.
type Environment struct {
	OS           string `json:"os"` // runtime.GOOS: windows, darwin, linux
	Arch         string `json:"arch"`
	Version      string `json:"version"`
	Elevated     bool   `json:"elevated"`
	TunSupported bool   `json:"tunSupported"`
	CanRelaunch  bool   `json:"canRelaunch"`
	ElevateHint  string `json:"elevateHint"`
	ConfigPath   string `json:"configPath"`
	// GeoSites are the names usable in "geosite" rules.
	GeoSites []string `json:"geoSites"`
	// ProcessRules reports whether "process" rules can work on this system.
	ProcessRules bool `json:"processRules"`
	// Web reports that the interface is shown in a web browser (netro -web),
	// not in the app's own window: there is no tray to quit from then.
	Web bool `json:"web"`
}

// Service owns the configuration and the engine.
type Service struct {
	store  *config.Store
	log    *logx.Log
	engine *engine.Engine

	// Emit, Quit and PickDir are injected by main so this package does not
	// depend on a running application (which keeps it testable).
	Emit func(name string, data any)
	Quit func()
	// PickDir shows the system's folder chooser and returns the choice, or
	// "" when the user cancels.
	PickDir func() (string, error)
	// Web is set when the interface is served to a browser (see Environment).
	Web bool
	// ReleaseInstance gives up the place of "the one running copy" before a
	// copy with administrator rights is started in this one's stead, and
	// ReclaimInstance takes it back when that did not happen.
	ReleaseInstance, ReclaimInstance func()
	// OnLanguage is told which language the interface is shown in (one of
	// config.Languages), for what is drawn outside the web view: the tray menu.
	OnLanguage func(lang string)

	mu  sync.Mutex
	cfg config.Config
	// saved is cfg as it was last written to the file (see save).
	saved *config.Config
	// unlocked is set once the app's own window has signed in (login.go);
	// loginMu takes the attempts one at a time.
	unlocked     bool
	loginMu      sync.Mutex
	loginWaiting atomic.Int32

	geoUpdating  atomic.Bool
	xrayUpdating atomic.Bool

	stop     chan struct{}
	lastUp   uint64
	lastDown uint64
	lastTick time.Time
	// The rates last worked out, for callers that ask again before enough
	// time has passed to measure new ones.
	upRate, downRate uint64
	// traffic is the rate of each of the last trafficSamples seconds, oldest
	// first: the chart of a window opened later starts with it.
	traffic []TrafficSample

	// session is held while a session is started, stopped or replaced, so
	// that a reconnect (stop, then start) cannot be cut in two by a
	// disconnect from the tray and end up connected again.
	session sync.Mutex
	// closed is set, under session, once the app is shutting down.
	closed bool
}

// New loads the configuration and prepares an idle service.
func New() (*Service, error) {
	store, err := config.NewStore()
	if err != nil {
		return nil, err
	}
	log := logx.New(500)
	cfg, err := store.Load()
	if err != nil {
		// A corrupt file must not brick the app; start from defaults and
		// tell the user why their profiles are gone.
		log.Errorf("could not read %s: %v (using defaults)", store.Path(), err)
		cfg = config.Default()
	}
	s := &Service{
		store:  store,
		log:    log,
		engine: engine.New(log, filepath.Dir(store.Path())),
		cfg:    cfg,
		Emit:   func(string, any) {},
		Quit:   func() {},
		stop:   make(chan struct{}),
	}
	s.remember()
	// A session whose way out is gone for good (an Xray core that keeps
	// dying) is replaced: a new one starts the core afresh, on a new port.
	// If that fails too, the session ends, and with it the system proxy or
	// TUN that would otherwise send everything to nowhere.
	s.engine.OnFailure = func(err error) {
		s.log.Warnf("%v: connecting again", err)
		if err := s.reconnect(); err != nil {
			s.log.Errorf("could not connect again (%v): disconnected", err)
		}
		s.Emit(EventStatus, s.GetStatus())
	}
	log.OnEntry(func(e logx.Entry) { s.Emit(EventLog, e) })
	s.loadGeoData()
	return s, nil
}

// ServiceStartup is called by Wails when the application starts.
func (s *Service) ServiceStartup(ctx context.Context, options application.ServiceOptions) error {
	s.engine.RecoverSystemProxy()
	s.engine.RecoverTunGuard()
	s.log.Infof("Netro %s started on %s/%s", Version, runtime.GOOS, runtime.GOARCH)
	go s.tick()
	go s.refreshSubscriptions()
	go s.refreshGeoData()
	return nil
}

// ServiceShutdown is called by Wails on exit. Restoring the network here is
// essential: the system proxy and TUN routes must not outlive the process.
func (s *Service) ServiceShutdown() error {
	close(s.stop)
	s.session.Lock()
	defer s.session.Unlock()
	// A connect still waiting for its turn must not set the system proxy
	// again on the way out.
	s.closed = true
	return s.engine.Stop()
}

func (s *Service) tick() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-t.C:
			st := s.GetStatus()
			s.mu.Lock()
			if len(s.traffic) >= trafficSamples {
				s.traffic = append(s.traffic[:0], s.traffic[1:]...)
			}
			s.traffic = append(s.traffic, TrafficSample{Up: st.UploadRate, Down: st.DownloadRate})
			s.mu.Unlock()
			s.Emit(EventStatus, st)
		}
	}
}

// TrafficSample is the traffic of one second, in bytes per second.
type TrafficSample struct {
	Up   uint64 `json:"up"`
	Down uint64 `json:"down"`
}

// trafficSamples is how many seconds the traffic chart shows (chart.js).
const trafficSamples = 60

// GetTraffic returns the rates of the last minute, one sample a second,
// oldest first. Each status event after it is the next sample.
func (s *Service) GetTraffic() []TrafficSample {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]TrafficSample{}, s.traffic...)
}

// GetEnvironment returns static facts about the platform.
func (s *Service) GetEnvironment() Environment {
	return Environment{
		OS:           runtime.GOOS,
		Arch:         runtime.GOARCH,
		Version:      Version,
		Elevated:     privilege.Elevated(),
		TunSupported: tunnel.Supported,
		CanRelaunch:  privilege.CanRelaunch && !s.Web, // not from a browser: see RelaunchElevated
		ElevateHint:  privilege.Hint(),
		ConfigPath:   s.store.Path(),
		GeoSites:     geo.SiteNames(),
		ProcessRules: process.Supported,
		Web:          s.Web,
	}
}

// GetConfig returns the whole configuration.
func (s *Service) GetConfig() config.Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.snapshot()
}

// save writes the configuration to its file. When that fails, what is in
// memory goes back to what the file holds: a change that was refused must
// not be half there (shown, used by the next connection, saved by the next
// change that does succeed). Caller holds s.mu.
func (s *Service) save() error {
	err := s.store.Save(s.cfg)
	if err != nil {
		if s.saved != nil {
			if data, merr := json.Marshal(s.saved); merr == nil {
				var back config.Config
				if json.Unmarshal(data, &back) == nil {
					s.cfg = back
				}
			}
		}
		return err
	}
	s.remember()
	return nil
}

// remember keeps a copy of the configuration as the file has it.
func (s *Service) remember() {
	data, err := json.Marshal(s.cfg)
	if err != nil {
		return
	}
	var copied config.Config
	if json.Unmarshal(data, &copied) == nil {
		s.saved = &copied
	}
}

// snapshot copies the config so callers cannot alias the slices. Caller
// holds s.mu.
func (s *Service) snapshot() config.Config {
	c := s.cfg
	c.Login.HasPassword = c.Login.Hash != ""
	c.Login.Salt, c.Login.Hash = "", ""
	c.Profiles = append([]config.Profile{}, s.cfg.Profiles...)
	c.Settings.Bypass = append([]string{}, s.cfg.Settings.Bypass...)
	c.RuleSets = make([]config.RuleSet, len(s.cfg.RuleSets))
	for i, rs := range s.cfg.RuleSets {
		rs.Rules = append([]config.Rule{}, rs.Rules...)
		c.RuleSets[i] = rs
	}
	return c
}

// GetStatus returns the current session state and traffic counters.
func (s *Service) GetStatus() Status {
	info, running := s.engine.Running()
	if !running {
		s.mu.Lock()
		s.lastUp, s.lastDown, s.lastTick = 0, 0, time.Time{}
		s.upRate, s.downRate = 0, 0
		mode := s.cfg.Settings.Mode
		s.mu.Unlock()
		return Status{Mode: mode}
	}
	stats := s.engine.Stats()
	st := Status{
		Running:     true,
		Mode:        info.Mode,
		ProfileID:   info.Profile.ID,
		ProfileName: info.Profile.Name,
		ListenAddr:  info.ListenAddr,
		TunName:     info.TunName,
		StartedAt:   info.StartedAt.UnixMilli(),
		Upload:      stats.Upload,
		Download:    stats.Download,
		Connections: stats.Connections,
	}
	s.mu.Lock()
	now := time.Now()
	if elapsed := now.Sub(s.lastTick).Seconds(); !s.lastTick.IsZero() && elapsed >= 0.5 {
		s.upRate, s.downRate = 0, 0
		if stats.Upload >= s.lastUp {
			s.upRate = uint64(float64(stats.Upload-s.lastUp) / elapsed)
		}
		if stats.Download >= s.lastDown {
			s.downRate = uint64(float64(stats.Download-s.lastDown) / elapsed)
		}
		s.lastUp, s.lastDown, s.lastTick = stats.Upload, stats.Download, now
	} else if s.lastTick.IsZero() {
		s.lastUp, s.lastDown, s.lastTick = stats.Upload, stats.Download, now
	}
	st.UploadRate, st.DownloadRate = s.upRate, s.downRate
	s.mu.Unlock()
	return st
}

// SaveProfile creates the profile when its ID is empty, otherwise updates
// it. The stored profile (with its ID) is returned.
func (s *Service) SaveProfile(p config.Profile) (config.Profile, error) {
	p.Sub = "" // set below, from what is stored
	if err := p.Validate(); err != nil {
		return p, err
	}
	s.mu.Lock()
	if p.Type == config.ProxyChain {
		if _, err := s.hops(p); err != nil {
			s.mu.Unlock()
			return p, err
		}
	}
	if p.ID == "" {
		p.ID = newID()
		s.cfg.Profiles = append(s.cfg.Profiles, p)
		if s.cfg.ActiveID == "" {
			s.cfg.ActiveID = p.ID
		}
	} else if existing := s.cfg.Find(p.ID); existing != nil {
		p.Sub = existing.Sub // where it came from is not the editor's to change
		if p.Sub != "" {
			p.Group = "" // its subscription is its group
		}
		*existing = p
	} else {
		s.mu.Unlock()
		return p, errors.New("profile not found")
	}
	err := s.save()
	s.mu.Unlock()
	if err != nil {
		return p, fmt.Errorf("save config: %w", err)
	}
	// Editing the server in use, or one of the chain in use, takes effect immediately.
	if info, running := s.engine.Running(); running && (info.Profile.ID == p.ID || slices.Contains(info.Profile.Chain, p.ID)) {
		return p, s.reconnect()
	}
	return p, nil
}

// DeleteProfile removes a profile, disconnecting first if it is in use.
func (s *Service) DeleteProfile(id string) error {
	if info, running := s.engine.Running(); running && info.Profile.ID == id {
		if err := s.Disconnect(); err != nil {
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := s.cfg.Profiles[:0]
	for _, p := range s.cfg.Profiles {
		if p.ID != id {
			// Chains it was part of go on without it (and say so when they
			// have become too short to connect with).
			p.Chain = slices.DeleteFunc(slices.Clone(p.Chain), func(hop string) bool { return hop == id })
			kept = append(kept, p)
		}
	}
	s.cfg.Profiles = kept
	if s.cfg.ActiveID == id {
		s.cfg.ActiveID = ""
		if len(kept) > 0 {
			s.cfg.ActiveID = kept[0].ID
		}
	}
	return s.save()
}

// SetActive selects the profile used by Connect and switches to it at once
// when a session is running.
func (s *Service) SetActive(id string) error {
	s.mu.Lock()
	if s.cfg.Find(id) == nil {
		s.mu.Unlock()
		return errors.New("profile not found")
	}
	s.cfg.ActiveID = id
	err := s.save()
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if _, running := s.engine.Running(); running {
		return s.reconnect()
	}
	return nil
}

// UpdateSettings stores new settings and applies them to a running session.
func (s *Service) UpdateSettings(settings config.Settings) error {
	s.mu.Lock()
	if settings.AllowWAN && !s.cfg.Login.Enabled {
		s.mu.Unlock()
		return errors.New("connections from the internet need the login: enable it first (Settings, Security)")
	}
	if settings.AllowWAN && settings.WanPort == settings.MixedPort {
		s.mu.Unlock()
		return errors.New("WAN access needs a port of its own, not the local one")
	}
	previous := s.cfg.Settings
	s.cfg.Settings = settings
	s.cfg.Normalize()
	err := s.save()
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if _, running := s.engine.Running(); running {
		// What a session does not depend on, or can change in place (the
		// rules), does not need a new session.
		s.mu.Lock()
		applied := s.cfg.Settings
		s.mu.Unlock()
		session := func(x config.Settings) config.Settings {
			x.RuleID, x.Theme, x.Language, x.GeoAutoUpdate, x.GeoIPURL, x.GeoSiteURL, x.XrayURL = "", "", "", false, "", "", ""
			x.Bypass = nil
			return x
		}
		if reflect.DeepEqual(session(applied), session(previous)) {
			undo := func() {
				s.mu.Lock()
				s.cfg.Settings = previous
				_ = s.save()
				s.mu.Unlock()
				_ = s.applyRules()
				_ = s.engine.SetBypass(previous.Bypass)
			}
			if !slices.Equal(applied.Bypass, previous.Bypass) {
				if err := s.engine.SetBypass(applied.Bypass); err != nil {
					undo()
					return err
				}
			}
			if applied.RuleID == previous.RuleID {
				return nil
			}
			if err := s.applyRules(); err != nil {
				undo()
				return err
			}
			s.Emit(EventStatus, s.GetStatus())
			return nil
		}
		if err := s.reconnect(); err != nil {
			// Do not leave the user disconnected because of a bad setting
			// (for example TUN without privileges): go back to what worked.
			s.mu.Lock()
			s.cfg.Settings = previous
			_ = s.save()
			s.mu.Unlock()
			if rollbackErr := s.Connect(); rollbackErr != nil {
				s.log.Errorf("could not restore the previous session: %v", rollbackErr)
			}
			return err
		}
	}
	s.Emit(EventStatus, s.GetStatus())
	return nil
}

// Connect starts a session with the active profile and current settings.
func (s *Service) Connect() error {
	s.session.Lock()
	defer s.session.Unlock()
	return s.connect()
}

// connect is Connect for callers that hold s.session.
func (s *Service) connect() error {
	if s.closed {
		return errors.New("the app is shutting down")
	}
	s.mu.Lock()
	profile := s.cfg.Find(s.cfg.ActiveID)
	if profile == nil {
		s.mu.Unlock()
		return errors.New("add and select a server first")
	}
	opts := engine.Options{Profile: *profile, Settings: s.snapshot().Settings}
	hops, err := s.hops(*profile)
	s.mu.Unlock()
	if err != nil {
		s.log.Errorf("connect failed: %v", err)
		return err
	}
	opts.Hops = hops

	rules, err := s.activeRules()
	if err != nil {
		s.log.Errorf("connect failed: %v", err)
		return err
	}
	opts.Rules = rules

	if err := s.engine.Start(opts); err != nil {
		s.log.Errorf("connect failed: %v", err)
		return err
	}
	s.Emit(EventStatus, s.GetStatus())
	return nil
}

// Disconnect ends the session and restores the network settings.
func (s *Service) Disconnect() error {
	s.session.Lock()
	err := s.engine.Stop()
	s.session.Unlock()
	if err != nil {
		s.log.Errorf("disconnect: %v", err)
	}
	s.Emit(EventStatus, s.GetStatus())
	return err
}

// reconnect replaces the running session. When there is none any more (the
// user disconnected while this was on its way) it leaves it at that.
func (s *Service) reconnect() error {
	s.session.Lock()
	defer s.session.Unlock()
	if _, running := s.engine.Running(); !running {
		return nil
	}
	if err := s.engine.Stop(); err != nil {
		s.log.Warnf("disconnect: %v", err)
	}
	return s.connect()
}

// TestLatency returns the round-trip time in milliseconds of an HTTP request
// sent through the given profile.
func (s *Service) TestLatency(id string) (int, error) {
	s.mu.Lock()
	profile := s.cfg.Find(id)
	if profile == nil {
		s.mu.Unlock()
		return 0, errors.New("profile not found")
	}
	p := *profile
	hops, err := s.hops(p)
	s.mu.Unlock()
	if err != nil {
		return 0, err
	}
	d, err := s.probe(p, hops)
	if err != nil {
		return 0, err
	}
	return max(1, int(d.Milliseconds())), nil
}

// probe times a round trip through a server, or through hops in a row.
func (s *Service) probe(p config.Profile, hops []config.Profile) (time.Duration, error) {
	timeout := 8 * time.Second
	if p.Type == config.ProxyXray {
		timeout = 25 * time.Second // includes starting the core when it is not the server in use
	}
	if p.Type == config.ProxyChain {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return s.engine.Probe(ctx, p, hops)
}

// hops returns the servers of a node chain, in order; nil for any other
// profile. The caller holds s.mu.
func (s *Service) hops(p config.Profile) ([]config.Profile, error) {
	if p.Type != config.ProxyChain {
		return nil, nil
	}
	hops := make([]config.Profile, 0, len(p.Chain))
	for i, id := range p.Chain {
		hop := s.cfg.Find(id)
		if hop == nil {
			return nil, fmt.Errorf("node %d of the chain no longer exists: edit the chain", i+1)
		}
		if hop.Type == config.ProxyChain {
			return nil, errors.New("a node chain cannot hold another chain")
		}
		hops = append(hops, *hop)
	}
	return hops, nil
}

// TestChainHop measures one step of a node chain, given as the IDs of its
// servers (as the dialog has them, saved or not). For the first server that
// is the round trip from this machine through it. For a later one it is what
// that server adds: the round trip through the chain up to and including it,
// less the one through the chain before it. Both are measured now, one after
// the other, so the result is an estimate and moves with the network.
func (s *Service) TestChainHop(ids []string, index int) (int, error) {
	if index < 0 || index >= len(ids) {
		return 0, errors.New("no such node")
	}
	s.mu.Lock()
	hops, err := s.hops(config.Profile{Type: config.ProxyChain, Chain: ids[:index+1]})
	s.mu.Unlock()
	if err != nil {
		return 0, err
	}
	through := func(hops []config.Profile) (time.Duration, error) {
		if len(hops) == 1 {
			return s.probe(hops[0], nil)
		}
		return s.probe(config.Profile{Type: config.ProxyChain}, hops)
	}
	total, err := through(hops)
	if err != nil {
		return 0, err
	}
	if index == 0 {
		return max(1, int(total.Milliseconds())), nil
	}
	before, err := through(hops[:index])
	if err != nil {
		return 0, fmt.Errorf("the nodes before this one: %w", err)
	}
	return max(1, int((total - before).Milliseconds())), nil
}

// Exit ends the program, restoring the network on the way out. It is for
// the web interface, where there is no tray menu to quit from.
func (s *Service) Exit() {
	if s.Quit != nil {
		// Not before the answer to this very call has left.
		time.AfterFunc(200*time.Millisecond, s.Quit)
	}
}

// ReportLanguage is called by the interface with the language it is showing
// itself in. That is the setting, or, when the setting says "follow the
// system", whatever the web view found the system's language to be, which
// only it can tell the same way on every platform.
func (s *Service) ReportLanguage(lang string) {
	if !slices.Contains(config.Languages, lang) {
		return
	}
	if s.OnLanguage != nil {
		s.OnLanguage(lang)
	}
}

// GetLogs returns the buffered log entries.
func (s *Service) GetLogs() []logx.Entry { return s.log.Entries() }

// ClearLogs empties the log buffer.
func (s *Service) ClearLogs() { s.log.Clear() }

// RelaunchElevated restarts the app with the rights TUN mode needs.
func (s *Service) RelaunchElevated() error {
	if !privilege.CanRelaunch {
		return errors.New(privilege.Hint())
	}
	if s.Web {
		// The prompt would appear on the machine Netro runs on, not in front
		// of whoever pressed the button, and the new copy would fight this
		// one for the port.
		return errors.New("not from the web interface: start Netro as administrator on its machine instead")
	}
	// The user elevates in order to use TUN, so the new instance should come
	// up in that mode. Save it first (the new process reads the file as soon
	// as it starts) and put it back if the prompt is declined.
	s.mu.Lock()
	previous := s.cfg.Settings.Mode
	s.cfg.Settings.Mode = config.ModeTun
	_ = s.save()
	s.mu.Unlock()
	if s.ReleaseInstance != nil {
		s.ReleaseInstance()
	}
	if err := privilege.Relaunch(); err != nil {
		if s.ReclaimInstance != nil {
			s.ReclaimInstance()
		}
		s.mu.Lock()
		s.cfg.Settings.Mode = previous
		_ = s.save()
		s.mu.Unlock()
		return fmt.Errorf("elevation was cancelled or failed: %w", err)
	}
	s.session.Lock()
	s.closed = true // the elevated copy takes over from here
	err := s.engine.Stop()
	s.session.Unlock()
	if err != nil {
		s.log.Warnf("disconnect: %v", err)
	}
	s.Quit()
	return nil
}

func newID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
