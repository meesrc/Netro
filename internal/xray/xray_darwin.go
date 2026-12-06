package xray

import "os/exec"

const (
	binaryName = "xray"
	assetOS    = "macos"
)

func hide(*exec.Cmd) {}

// macOS has no way to tie a child to its parent's life short of the child
// cooperating; a core left behind by a crash is listed in docs/ROADMAP.md.
func tie(*exec.Cmd) (release func()) { return func() {} }
