//go:build !linux

package main

// closeToTray: Windows and macOS always provide a tray / menu bar icon, so
// closing the window only hides it and the proxy keeps running.
const closeToTray = true
