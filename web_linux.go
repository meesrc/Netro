package main

import (
	"errors"
	"os"
	"os/exec"
)

// attachConsole: a program started from a terminal already prints there.
func attachConsole() {}

// openBrowser opens the address in the default browser, on a machine with a
// desktop. On a server without one there is nothing to open it with.
func openBrowser(address string) error {
	if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		return errors.New("no desktop session")
	}
	return exec.Command("xdg-open", address).Start()
}
