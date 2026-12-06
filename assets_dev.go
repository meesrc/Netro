//go:build !production

package main

import (
	"io/fs"
	"os"
)

func init() {
	// `wails3 dev` assumes a frontend dev server (Vite) and tells the app to
	// load the UI from it. Netro has none, so ignore that and serve our own
	// files.
	os.Unsetenv("FRONTEND_DEVSERVER_URL")
}

// frontendAssets serves ./frontend from disk when it is there, so edits to
// HTML/CSS/JS show up on reload (Ctrl+R) without rebuilding the Go binary.
// Development builds started elsewhere fall back to the embedded copy.
func frontendAssets() fs.FS {
	if _, err := os.Stat("frontend/index.html"); err == nil {
		return os.DirFS("frontend")
	}
	return embeddedAssets()
}
