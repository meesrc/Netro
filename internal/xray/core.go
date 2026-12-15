package xray

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

// DefaultSource is where the core comes from unless the settings say
// otherwise: the latest release of the official project.
const DefaultSource = "https://github.com/XTLS/Xray-core"

// maxBinary bounds what is unpacked (the core is around 30 MB).
const maxBinary = 256 << 20

// Info describes the core in the data folder.
type Info struct {
	// Supported is false where the project publishes no build for this
	// system and processor.
	Supported bool   `json:"supported"`
	Installed bool   `json:"installed"`
	Version   string `json:"version"`
	// UpToDate is set by Install when what is installed is already what the
	// source offers, so nothing was downloaded.
	UpToDate bool `json:"upToDate"`
}

// installed is the note kept beside the core about where it came from.
type installed struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"` // of the archive it was unpacked from
	Source  string `json:"source"` // the archive's address
}

// Binary is the path of the core inside dir.
func Binary(dir string) string { return filepath.Join(dir, binaryName) }

func notePath(dir string) string { return filepath.Join(dir, "installed.json") }

// asset is the name of the release archive for this system, or "".
func asset() string {
	arch := map[string]string{
		"amd64": "64", "386": "32", "arm64": "arm64-v8a", "arm": "arm32-v7a",
		"riscv64": "riscv64", "loong64": "loong64", "ppc64le": "ppc64le",
	}[runtime.GOARCH]
	if assetOS == "" || arch == "" {
		return ""
	}
	return "Xray-" + assetOS + "-" + arch + ".zip"
}

// Supported reports whether there is a core for this system.
func Supported() bool { return asset() != "" }

// Source turns the address in the settings into the address of the archive
// to download. Understood are: nothing (the default), a project page
// (https://github.com/XTLS/Xray-core, with or without /releases or
// /releases/latest) for its latest release, a release page
// (.../releases/tag/v25.1.1) for that version, and the address of a .zip.
func Source(custom string) (string, error) {
	name := asset()
	if name == "" {
		return "", fmt.Errorf("there is no Xray core for %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	custom = strings.TrimSpace(custom)
	if custom == "" {
		custom = DefaultSource
	}
	// Only over HTTPS: what is downloaded is run, and the checksum that
	// verifies it comes from the same place, so over plain HTTP whoever is
	// on the way could replace both.
	u, err := url.Parse(custom)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return "", errors.New("the Xray core address must be an https:// address")
	}
	path := strings.TrimRight(u.Path, "/")
	if strings.HasSuffix(strings.ToLower(path), ".zip") {
		return custom, nil
	}
	base, rest, hasReleases := strings.Cut(path, "/releases")
	origin := u.Scheme + "://" + u.Host + base
	if !hasReleases || rest == "" || rest == "/latest" {
		return origin + "/releases/latest/download/" + name, nil
	}
	parts := strings.Split(strings.TrimPrefix(rest, "/"), "/")
	if len(parts) >= 2 && (parts[0] == "tag" || parts[0] == "download") && parts[1] != "" {
		return origin + "/releases/download/" + parts[1] + "/" + name, nil
	}
	return "", errors.New("the Xray core address is not a project page, a release page (.../releases/tag/v1.2.3) or a .zip file")
}

// Current describes what is in dir.
func Current(dir string) Info {
	info := Info{Supported: Supported()}
	if _, err := os.Stat(Binary(dir)); err != nil {
		return info
	}
	info.Installed = true
	var note installed
	if data, err := os.ReadFile(notePath(dir)); err == nil && json.Unmarshal(data, &note) == nil && note.Version != "" {
		info.Version = note.Version
		return info
	}
	// Put there by hand: ask it.
	info.Version, _ = version(Binary(dir))
	return info
}

var versionLine = regexp.MustCompile(`(?m)^Xray (\S+)`)

// version runs the core and reads the version it reports.
func version(binary string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "version")
	hide(cmd)
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("the downloaded core does not run on this system: %w", err)
	}
	m := versionLine.FindSubmatch(out)
	if m == nil {
		return "", errors.New("the downloaded program does not report itself as Xray")
	}
	return string(m[1]), nil
}

var digestLine = regexp.MustCompile(`(?mi)^SHA(?:2-)?256\s*=\s*([0-9a-f]{64})\s*$`)

// Fetch downloads an address; the service supplies it (through the session
// when there is one).
type Fetch func(ctx context.Context, url string, limit int) ([]byte, error)

// Install downloads the core that source (see Source) stands for and puts it
// in dir. A core that is running keeps running; the new one is used from the
// next connect on. When the release's published checksum shows that this
// very archive is already installed, nothing is downloaded.
func Install(ctx context.Context, dir, source string, fetch Fetch, logf func(format string, args ...any)) (Info, error) {
	address, err := Source(source)
	if err != nil {
		return Current(dir), err
	}
	var note installed
	if data, err := os.ReadFile(notePath(dir)); err == nil {
		_ = json.Unmarshal(data, &note)
	}
	// The project publishes checksums beside each archive.
	want := ""
	if digest, err := fetch(ctx, address+".dgst", 64<<10); err == nil {
		if m := digestLine.FindSubmatch(digest); m != nil {
			want = strings.ToLower(string(m[1]))
		}
	}
	if want == "" {
		logf("xray: no checksum is published for %s; the download is not verified", address)
	} else if want == note.SHA256 {
		if _, err := os.Stat(Binary(dir)); err == nil {
			info := Current(dir)
			info.UpToDate = true
			return info, nil
		}
	}

	archive, err := fetch(ctx, address, 128<<20)
	if err != nil {
		return Current(dir), fmt.Errorf("download the Xray core: %w", err)
	}
	sum := sha256.Sum256(archive)
	got := hex.EncodeToString(sum[:])
	if want != "" && got != want {
		return Current(dir), errors.New("the downloaded Xray core does not match its published checksum")
	}
	reader, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return Current(dir), fmt.Errorf("the download is not the release archive: %w", err)
	}
	var binary []byte
	for _, f := range reader.File {
		if f.Name != binaryName {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return Current(dir), err
		}
		binary, err = io.ReadAll(io.LimitReader(rc, maxBinary+1))
		rc.Close()
		if err != nil || len(binary) > maxBinary {
			return Current(dir), errors.New("the archive cannot be unpacked")
		}
	}
	if binary == nil {
		return Current(dir), fmt.Errorf("the archive has no %s in it", binaryName)
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Current(dir), err
	}
	// Tried out under another name before it replaces anything.
	fresh := filepath.Join(dir, "new-"+binaryName)
	if err := os.WriteFile(fresh, binary, 0o755); err != nil {
		return Current(dir), err
	}
	v, err := version(fresh)
	if err != nil {
		_ = os.Remove(fresh)
		return Current(dir), err
	}
	// A program that is running cannot be overwritten everywhere, but it can
	// be moved aside.
	target, old := Binary(dir), filepath.Join(dir, "old-"+binaryName)
	_ = os.Remove(old)
	_ = os.Rename(target, old)
	if err := os.Rename(fresh, target); err != nil {
		_ = os.Rename(old, target)
		_ = os.Remove(fresh)
		return Current(dir), err
	}
	_ = os.Remove(old) // stays until the next time if it is in use
	data, _ := json.MarshalIndent(installed{Version: v, SHA256: got, Source: address}, "", "  ")
	_ = os.WriteFile(notePath(dir), data, 0o600)
	logf("xray: core %s installed from %s", v, address)
	return Current(dir), nil
}
