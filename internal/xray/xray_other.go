//go:build !windows && !linux && !darwin

package xray

import "os/exec"

// No release archive is looked for on other systems.
const (
	binaryName = "xray"
	assetOS    = ""
)

func hide(*exec.Cmd) {}

func tie(*exec.Cmd) (release func()) { return func() {} }
