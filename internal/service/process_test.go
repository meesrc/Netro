package service

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The rule dialog reads these field names.
func TestScanProcessesShape(t *testing.T) {
	dir := t.TempDir()
	name := "tool"
	if runtime.GOOS == "windows" {
		name = "tool.exe"
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	s := &Service{}
	result, err := s.ScanProcesses(dir)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(result)
	want := `{"programs":[{"name":"` + name + `","path":`
	if !strings.HasPrefix(string(raw), want) || !strings.HasSuffix(string(raw), `"truncated":false}`) {
		t.Errorf("JSON is %s", raw)
	}

	empty, err := s.ScanProcesses(t.TempDir())
	if raw, _ := json.Marshal(empty); err != nil || string(raw) != `{"programs":[],"truncated":false}` {
		t.Errorf("empty folder: %s, %v", raw, err)
	}
	if _, err := s.ScanProcesses(""); err == nil {
		t.Error("an empty path was accepted")
	}
	if _, err := s.PickDirectory(); err == nil {
		t.Error("PickDirectory without a chooser did not report it")
	}
}
