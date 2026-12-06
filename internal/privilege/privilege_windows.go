package privilege

import (
	"os"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

// Elevated reports whether the process runs with administrator rights.
func Elevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// Hint explains how to obtain the rights TUN mode needs.
func Hint() string {
	return "TUN mode needs administrator rights. Restart Netro as administrator."
}

// CanRelaunch reports whether Relaunch is implemented on this OS.
const CanRelaunch = true

// Relaunch starts a new elevated instance through the UAC prompt. The caller
// should quit the current instance when it returns nil.
func Relaunch() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	verb, _ := syscall.UTF16PtrFromString("runas")
	file, _ := syscall.UTF16PtrFromString(exe)
	args, _ := syscall.UTF16PtrFromString(strings.Join(quoteArgs(os.Args[1:]), " "))
	return windows.ShellExecute(0, verb, file, args, nil, windows.SW_SHOWNORMAL)
}

func quoteArgs(args []string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = syscall.EscapeArg(a)
	}
	return out
}
