package service

import (
	"context"
	"errors"
	"time"

	"netro/internal/xray"
)

// GetXray describes the Xray core in the data folder (data/xray).
func (s *Service) GetXray() xray.Info { return xray.Current(s.engine.XrayDir()) }

// UpdateXray downloads the Xray core from the address in the settings (the
// latest official release unless one is given) and installs it. A session
// that is using the core carries on with the one it started; the new one is
// used from the next connect on.
func (s *Service) UpdateXray() (xray.Info, error) {
	dir := s.engine.XrayDir()
	if !s.xrayUpdating.CompareAndSwap(false, true) {
		return xray.Current(dir), errors.New("the Xray core is already being downloaded")
	}
	defer s.xrayUpdating.Store(false)

	s.mu.Lock()
	source := s.cfg.Settings.XrayURL
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	info, err := xray.Install(ctx, dir, source, s.fetchLimit, s.log.Infof)
	if err != nil {
		s.log.Errorf("xray: %v", err)
	}
	return info, err
}
