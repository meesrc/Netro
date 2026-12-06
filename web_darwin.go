package main

import "os/exec"

// attachConsole: a program started from a terminal already prints there.
func attachConsole() {}

// openBrowser opens the address in the default browser.
func openBrowser(address string) error { return exec.Command("open", address).Start() }
