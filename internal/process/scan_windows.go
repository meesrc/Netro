package process

import (
	"io/fs"
	"path/filepath"
	"strings"
)

// isExecutable: on Windows a program is a file named *.exe.
func isExecutable(path string, _ fs.DirEntry) bool {
	return strings.EqualFold(filepath.Ext(path), ".exe")
}
