package singleton

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOneCopy(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data") // not there yet, as on the first start
	first, err := Acquire(dir)
	if err != nil {
		t.Fatal(err)
	}
	woken := make(chan struct{}, 4)
	first.OnWake(func() { woken <- struct{}{} })

	// A second copy does not get the lock, and can bring the first forward.
	if _, err := Acquire(dir); !errors.Is(err, ErrRunning) {
		t.Fatalf("a second copy: %v", err)
	}
	if !Wake(dir) {
		t.Fatal("the first copy did not answer")
	}
	select {
	case <-woken:
	case <-time.After(3 * time.Second):
		t.Fatal("the first copy was not woken")
	}

	// Somebody who does not know the secret wakes nobody.
	note := filepath.Join(dir, wakeName)
	good, _ := os.ReadFile(note)
	port := string(good[:len(good)-34])
	os.WriteFile(note, []byte(port+" 00000000000000000000000000000000\n"), 0o600)
	if Wake(dir) {
		t.Error("woken without the secret")
	}
	os.WriteFile(note, good, 0o600)

	// Handing over: released, another copy may run; that failing, it is taken back.
	first.Release()
	if Wake(dir) {
		t.Error("a released copy answered")
	}
	second, err := Acquire(dir)
	if err != nil {
		t.Fatalf("after the release: %v", err)
	}
	first.Reclaim() // taken: stays without
	second.Release()
	first.Reclaim()
	if _, err := Acquire(dir); !errors.Is(err, ErrRunning) {
		t.Errorf("after reclaiming: %v", err)
	}
	if !Wake(dir) {
		t.Error("the reclaimed copy does not answer")
	}
	first.Release()

	// Another data folder is another program.
	a, err := Acquire(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a.Release()
}
