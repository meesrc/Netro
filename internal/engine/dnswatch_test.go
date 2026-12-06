package engine

import (
	"context"
	"errors"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"netro/internal/dns"
	"netro/internal/logx"
)

func TestDNSWatcherFollowsTheSystem(t *testing.T) {
	resolver := dns.New(func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("unused")
	}, "1.1.1.1")
	resolver.Direct = &dns.Direct{}
	resolver.Direct.SetServers([]string{"192.168.1.1"})

	var mu sync.Mutex
	system := []string{"192.168.1.1"}
	var systemErr error
	var lookups atomic.Int32
	set := func(servers []string, err error) {
		mu.Lock()
		system, systemErr = servers, err
		mu.Unlock()
	}
	w := newDNSWatcher(logx.New(10), resolver, []string{"192.168.1.1"}, func() ([]string, error) {
		lookups.Add(1)
		mu.Lock()
		defer mu.Unlock()
		return system, systemErr
	})
	w.delay = 30 * time.Millisecond

	// settle fires a burst of events and waits for the lookup they cause.
	settle := func() {
		t.Helper()
		before := lookups.Load()
		for range 5 {
			w.trigger()
		}
		deadline := time.Now().Add(2 * time.Second)
		for lookups.Load() == before {
			if time.Now().After(deadline) {
				t.Fatal("no lookup after a network change")
			}
			time.Sleep(5 * time.Millisecond)
		}
		time.Sleep(20 * time.Millisecond) // let refresh finish applying
		if got := lookups.Load() - before; got != 1 {
			t.Fatalf("a burst of events caused %d lookups, want 1", got)
		}
	}
	want := func(servers ...string) {
		t.Helper()
		if got := resolver.Direct.Servers(); !slices.Equal(got, servers) {
			t.Fatalf("direct servers = %v, want %v", got, servers)
		}
	}

	settle() // nothing changed
	want("192.168.1.1")

	set([]string{"10.0.0.1", "10.0.0.2"}, nil) // moved to another network
	settle()
	want("10.0.0.1", "10.0.0.2")

	set(nil, errors.New("no network")) // offline: keep the last known servers
	settle()
	want("10.0.0.1", "10.0.0.2")

	set([]string{"192.168.1.1"}, nil) // back home
	settle()
	want("192.168.1.1")

	// After stop, events are ignored.
	w.stop()
	set([]string{"172.16.0.1"}, nil)
	before := lookups.Load()
	w.trigger()
	time.Sleep(100 * time.Millisecond)
	if lookups.Load() != before {
		t.Fatal("lookup after stop")
	}
	want("192.168.1.1")
}
