// Package logx is a small in-memory ring logger whose entries are shown in
// the UI.
package logx

import (
	"fmt"
	"sync"
	"time"
)

// Entry is one log line.
type Entry struct {
	Time    int64  `json:"time"` // Unix milliseconds
	Level   string `json:"level"`
	Message string `json:"message"`
}

// Log keeps the most recent entries and notifies an optional listener.
type Log struct {
	mu      sync.Mutex
	entries []Entry
	limit   int
	onEntry func(Entry)
}

// New returns a log holding at most limit entries.
func New(limit int) *Log { return &Log{limit: limit} }

// OnEntry registers a callback invoked (outside the lock) for every entry.
func (l *Log) OnEntry(fn func(Entry)) {
	l.mu.Lock()
	l.onEntry = fn
	l.mu.Unlock()
}

func (l *Log) add(level, msg string) {
	e := Entry{Time: time.Now().UnixMilli(), Level: level, Message: msg}
	l.mu.Lock()
	l.entries = append(l.entries, e)
	if over := len(l.entries) - l.limit; over > 0 {
		l.entries = append(l.entries[:0], l.entries[over:]...)
	}
	fn := l.onEntry
	l.mu.Unlock()
	if fn != nil {
		fn(e)
	}
}

func (l *Log) Infof(format string, args ...any)  { l.add("info", fmt.Sprintf(format, args...)) }
func (l *Log) Warnf(format string, args ...any)  { l.add("warn", fmt.Sprintf(format, args...)) }
func (l *Log) Errorf(format string, args ...any) { l.add("error", fmt.Sprintf(format, args...)) }

// Entries returns a copy of the buffered entries, oldest first.
func (l *Log) Entries() []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]Entry{}, l.entries...)
}

// Clear drops all buffered entries.
func (l *Log) Clear() {
	l.mu.Lock()
	l.entries = nil
	l.mu.Unlock()
}
