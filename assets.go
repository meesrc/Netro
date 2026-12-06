package main

import (
	"embed"
	"io/fs"
)

// The frontend is plain HTML/CSS/JS with no build step: the files in
// ./frontend are embedded into the binary exactly as they are written.
//
//go:embed all:frontend
var embeddedFrontend embed.FS

func embeddedAssets() fs.FS {
	sub, err := fs.Sub(embeddedFrontend, "frontend")
	if err != nil {
		panic(err) // cannot happen: the directory is embedded above
	}
	return sub
}
