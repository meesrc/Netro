//go:build production

package main

import "io/fs"

// frontendAssets always uses the copy embedded in the binary in release
// builds (`wails3 build` sets the production tag).
func frontendAssets() fs.FS { return embeddedAssets() }
