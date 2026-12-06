package xray

import (
	"os/exec"
	"syscall"
)

const (
	binaryName = "xray"
	assetOS    = "linux"
)

// hide asks the kernel to end the core when this program dies. (It has to
// be set before the start, which is where hide is called.)
func hide(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
}

func tie(*exec.Cmd) (release func()) { return func() {} }
