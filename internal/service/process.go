package service

import (
	"errors"

	"netro/internal/process"
)

// ProcessScan is the result of ScanProcesses.
type ProcessScan struct {
	Programs []process.Executable `json:"programs"`
	// Truncated reports that the folder holds more than was listed.
	Truncated bool `json:"truncated"`
}

// PickDirectory lets the user choose a folder with the system dialog. It
// returns "" when the dialog is cancelled.
func (s *Service) PickDirectory() (string, error) {
	if s.PickDir == nil {
		return "", errors.New("no folder chooser is available; type the path instead")
	}
	return s.PickDir()
}

// ScanProcesses lists the programs in a folder and its subfolders, for
// turning them into process rules.
func (s *Service) ScanProcesses(dir string) (ProcessScan, error) {
	found, truncated, err := process.Scan(dir)
	if err != nil {
		return ProcessScan{Programs: []process.Executable{}}, err
	}
	if found == nil {
		found = []process.Executable{}
	}
	return ProcessScan{Programs: found, Truncated: truncated}, nil
}
