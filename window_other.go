//go:build !windows

package main

// freeWindowInTray: on macOS the window is only hidden when it is closed, as
// before: making a new one from the menu bar has not been tried there (see
// docs/ROADMAP.md). On Linux closing the window quits (closeToTray).
const freeWindowInTray = false
