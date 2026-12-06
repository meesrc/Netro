// Package singleton keeps the program to one running copy for each data
// folder, whether that copy shows a window or serves the web interface: two
// would fight over the ports, the configuration file and the system proxy.
//
// The first copy holds a lock on a file in the data folder for as long as it
// runs (the system drops it when the process ends, however it ends). A copy
// started after it finds the lock taken, tells the first one to show itself
// and exits. To be told, the first listens on a port of this machine only;
// the port and a secret made up for this run are in a second file beside the
// lock, which only the same user can read.
package singleton

import (
	"bufio"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ErrRunning is returned by Acquire when another copy holds the lock.
var ErrRunning = errors.New("Netro is already running")

const (
	lockName = "netro.lock"
	wakeName = "netro.instance"
)

// Lock is held by the one running copy.
type Lock struct {
	dir string

	mu     sync.Mutex
	file   *os.File
	ln     net.Listener
	onWake func()
}

// Acquire takes the lock of the data folder dir, or returns ErrRunning. Where
// locking is not possible at all (an unusual file system), the program runs
// without the guarantee rather than not at all: the returned lock is then
// one that holds nothing.
func Acquire(dir string) (*Lock, error) {
	l := &Lock{dir: dir}
	if err := l.take(); err != nil {
		return nil, err
	}
	return l, nil
}

func (l *Lock) take() error {
	// On the very first start the data folder is not there yet.
	_ = os.MkdirAll(l.dir, 0o700)
	file, err := os.OpenFile(filepath.Join(l.dir, lockName), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil // see Acquire
	}
	if err := lockFile(file); err != nil {
		file.Close()
		if errors.Is(err, errLocked) {
			return ErrRunning
		}
		return nil
	}
	l.mu.Lock()
	l.file = file
	l.mu.Unlock()
	l.listen()
	return nil
}

// listen opens the door later copies knock on. Without it the lock still
// holds; they just cannot bring this copy to the front.
func (l *Lock) listen() {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		ln.Close()
		return
	}
	secret := hex.EncodeToString(raw)
	note := fmt.Sprintf("%d %s\n", ln.Addr().(*net.TCPAddr).Port, secret)
	if err := os.WriteFile(filepath.Join(l.dir, wakeName), []byte(note), 0o600); err != nil {
		ln.Close()
		return
	}
	l.mu.Lock()
	l.ln = ln
	l.mu.Unlock()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				line, _ := bufio.NewReaderSize(conn, 128).ReadString('\n')
				if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(line)), []byte(secret)) != 1 {
					return
				}
				l.mu.Lock()
				wake := l.onWake
				l.mu.Unlock()
				if wake != nil {
					wake()
				}
				_, _ = conn.Write([]byte("ok\n"))
			}()
		}
	}()
}

// OnWake sets what happens when another copy is started: this one shows
// itself in its place.
func (l *Lock) OnWake(wake func()) {
	l.mu.Lock()
	l.onWake = wake
	l.mu.Unlock()
}

// Release gives the lock up: when the program ends, or to hand over to a
// copy it has started in its place.
func (l *Lock) Release() {
	l.mu.Lock()
	file, ln := l.file, l.ln
	l.file, l.ln = nil, nil
	l.mu.Unlock()
	if ln != nil {
		ln.Close()
		_ = os.Remove(filepath.Join(l.dir, wakeName))
	}
	if file != nil {
		unlockFile(file)
		file.Close()
	}
}

// Reclaim takes the lock again after a Release whose handover did not happen.
func (l *Lock) Reclaim() {
	l.mu.Lock()
	held := l.file != nil
	l.mu.Unlock()
	if !held {
		_ = l.take()
	}
}

// Wake tells the copy that holds the lock of dir to show itself. It reports
// whether that copy answered.
func Wake(dir string) bool {
	data, err := os.ReadFile(filepath.Join(dir, wakeName))
	if err != nil {
		return false
	}
	port, secret, ok := strings.Cut(strings.TrimSpace(string(data)), " ")
	if !ok {
		return false
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), 2*time.Second)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte(secret + "\n")); err != nil {
		return false
	}
	answer, _ := bufio.NewReader(conn).ReadString('\n')
	return strings.TrimSpace(answer) == "ok"
}

// errLocked is what lockFile returns when somebody else holds the lock.
var errLocked = errors.New("locked")
