package main

import (
	"log"
	"os"
	"os/exec"
	"syscall"
)

// attachConsole connects the program to the terminal it was started from.
// The Windows build is a window application, which has no console of its
// own: without this nothing it prints would be seen.
func attachConsole() {
	if _, err := os.Stdout.Stat(); err == nil {
		return // the output was sent somewhere (netro -web > file): leave it there
	}
	const attachParentProcess = ^uintptr(0) // ATTACH_PARENT_PROCESS
	if r, _, _ := syscall.NewLazyDLL("kernel32.dll").NewProc("AttachConsole").Call(attachParentProcess); r == 0 {
		return // started without a terminal, or its output already goes somewhere
	}
	if out, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0); err == nil {
		os.Stdout, os.Stderr = out, out
		log.SetOutput(out) // it took the old, missing one when the program started
	}
}

// openBrowser opens the address in the default browser.
func openBrowser(address string) error {
	return exec.Command("rundll32", "url.dll,FileProtocolHandler", address).Start()
}
