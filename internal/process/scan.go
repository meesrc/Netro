package process

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Executable is a program file found by Scan.
type Executable struct {
	Name string `json:"name"`
	Path string `json:"path"`
}

const (
	// ScanLimit bounds how many programs one scan returns.
	ScanLimit = 2000
	// scanMaxDepth bounds how deep below the directory a scan looks.
	scanMaxDepth = 10
	// scanMaxEntries bounds how many files and folders a scan visits, so
	// that pointing it at a whole drive ends in reasonable time.
	scanMaxEntries = 300000
)

// Scan lists the program files in dir and its subdirectories, sorted by
// path. truncated reports that a limit was reached and the list is not
// complete. Folders that cannot be read are skipped; links are not followed.
func Scan(dir string) (found []Executable, truncated bool, err error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil, false, errors.New("choose a folder first")
	}
	dir, err = filepath.Abs(dir)
	if err != nil {
		return nil, false, err
	}
	// Rules by path must carry the path the system reports for the running
	// program, which is the real one, not one that leads through a link.
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		dir = resolved
	}
	info, err := os.Stat(dir)
	if err != nil {
		return nil, false, err
	}
	if !info.IsDir() {
		return nil, false, fmt.Errorf("%s is not a folder", dir)
	}

	visited := 0
	stop := errors.New("limit reached")
	// Walking the folder as a file system of its own, rather than by its
	// path, opens it even when it is itself a link (/opt/app -> app-1.2, a
	// junction on Windows); links inside it are still not followed.
	walkErr := fs.WalkDir(os.DirFS(dir), ".", func(rel string, d fs.DirEntry, err error) error {
		path := filepath.Join(dir, filepath.FromSlash(rel))
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir // unreadable folder
			}
			return nil
		}
		if visited++; visited > scanMaxEntries {
			return stop
		}
		if d.IsDir() {
			if rel != "." && strings.Count(rel, "/")+1 >= scanMaxDepth {
				truncated = true
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if !isExecutable(path, d) {
			return nil
		}
		if len(found) >= ScanLimit {
			return stop
		}
		found = append(found, Executable{Name: d.Name(), Path: path})
		return nil
	})
	if errors.Is(walkErr, stop) {
		truncated = true
	} else if walkErr != nil {
		return nil, false, walkErr
	}
	sort.Slice(found, func(i, j int) bool { return found[i].Path < found[j].Path })
	return found, truncated, nil
}
