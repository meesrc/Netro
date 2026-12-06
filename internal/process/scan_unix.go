//go:build !windows

package process

import (
	"io/fs"
	"path/filepath"
	"strings"
)

// notPrograms are files that commonly carry the execute bit without being
// something a connection could be attributed to: libraries, and scripts,
// whose connections belong to the interpreter that runs them.
var notPrograms = map[string]bool{
	".so": true, ".dylib": true, ".a": true, ".o": true,
	".sh": true, ".bash": true, ".zsh": true, ".fish": true, ".py": true, ".pl": true, ".rb": true, ".js": true,
	".txt": true, ".md": true, ".json": true, ".xml": true, ".yml": true, ".yaml": true, ".conf": true,
	".png": true, ".jpg": true, ".svg": true, ".desktop": true,
}

// isExecutable: on Unix systems a program is a file with an execute bit.
// That includes macOS app bundles, whose program sits in Contents/MacOS.
func isExecutable(path string, d fs.DirEntry) bool {
	info, err := d.Info()
	if err != nil || info.Mode().Perm()&0o111 == 0 {
		return false
	}
	name := strings.ToLower(d.Name())
	if notPrograms[filepath.Ext(name)] || strings.Contains(name, ".so.") {
		return false
	}
	return true
}
