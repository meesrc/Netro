package xray

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

// startTimeout is how long the core gets to open its port.
const startTimeout = 15 * time.Second

// A core that stops on its own is started again, at first at once and then
// with longer waits; one that keeps dying within moments is given up on.
var (
	restartDelay    = time.Second
	restartMaxDelay = 30 * time.Second
	restartStable   = time.Minute // a run this long counts as healthy again
	restartGiveUp   = 6           // failures in a row
)

// Process is a running core, restarted if it stops on its own.
type Process struct {
	// Port is the SOCKS5 port it listens on, on 127.0.0.1. It stays the
	// same across restarts.
	Port int

	binary, dir string
	config      []byte
	logf        func(format string, args ...any)

	mu      sync.Mutex
	cmd     *exec.Cmd
	release func()
	exited  chan struct{} // closed when the current run has ended
	stopped bool
	last    []string      // its latest output, for error messages
	done    chan struct{} // closed when nothing will be started any more
}

// ErrNotInstalled is returned by Start when there is no core in dir.
var ErrNotInstalled = errors.New("the Xray core is not installed: get it in Settings, under Xray core")

// Start runs the core in dir with the outline's configuration and waits for
// its SOCKS5 port. What the core prints goes to logf, line by line.
func Start(dir string, o *Outline, logf func(format string, args ...any)) (*Process, error) {
	binary := Binary(dir)
	if _, err := os.Stat(binary); err != nil {
		return nil, ErrNotInstalled
	}
	// A port nobody uses: ask the system for one and give it back.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	port := probe.Addr().(*net.TCPAddr).Port
	probe.Close()
	config, err := o.Config(port)
	if err != nil {
		return nil, err
	}
	p := &Process{Port: port, binary: binary, dir: dir, config: config, logf: logf, done: make(chan struct{})}
	exited, err := p.launch()
	if err != nil {
		close(p.done)
		return nil, err
	}
	if err := p.waitForPort(exited); err != nil {
		close(p.done) // nothing is watching it yet
		p.Stop()
		return nil, err
	}
	go p.supervise(exited)
	return p, nil
}

// launch starts one run of the core and returns the channel that is closed
// when it ends.
func (p *Process) launch() (chan struct{}, error) {
	// The configuration holds the server's credentials, so it is handed over
	// directly and never written to a file.
	cmd := exec.Command(p.binary, "run", "-c", "stdin:")
	cmd.Dir = p.dir
	cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+p.dir)
	cmd.Stdin = bytes.NewReader(p.config)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = cmd.Stdout
	hide(cmd)

	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		return nil, errors.New("stopped")
	}
	if err := cmd.Start(); err != nil {
		p.mu.Unlock()
		return nil, fmt.Errorf("start the Xray core: %w", err)
	}
	exited := make(chan struct{})
	p.cmd, p.exited, p.release, p.last = cmd, exited, tie(cmd), nil
	release := p.release
	p.mu.Unlock()

	go func() {
		lines := bufio.NewScanner(out)
		lines.Buffer(make([]byte, 64<<10), 1<<20)
		for lines.Scan() {
			line := strings.TrimSpace(lines.Text())
			if line == "" {
				continue
			}
			p.mu.Lock()
			if p.last = append(p.last, line); len(p.last) > 6 {
				p.last = p.last[1:]
			}
			p.mu.Unlock()
			p.logf("xray: %s", line)
		}
		_ = cmd.Wait()
		release()
		close(exited)
	}()
	return exited, nil
}

// waitForPort waits until the run that ends with exited accepts connections.
func (p *Process) waitForPort(exited chan struct{}) error {
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(p.Port))
	deadline := time.Now().Add(startTimeout)
	for {
		select {
		case <-exited:
			return fmt.Errorf("the Xray core did not accept the configuration: %s", p.output())
		default:
		}
		if conn, err := net.DialTimeout("tcp", address, 200*time.Millisecond); err == nil {
			conn.Close()
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the Xray core did not start in time: %s", p.output())
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// supervise starts the core again whenever it ends without having been
// stopped, on the same port, so the session in front of it carries on.
func (p *Process) supervise(exited chan struct{}) {
	defer close(p.done)
	failures, delay := 0, restartDelay
	for {
		started := time.Now()
		<-exited
		if p.isStopped() {
			return
		}
		if time.Since(started) >= restartStable {
			failures, delay = 0, restartDelay
		}
		failures++
		if failures > restartGiveUp {
			p.logf("xray: the core keeps stopping (%s); giving up. Connections through it fail until the next connect", p.output())
			return
		}
		p.logf("xray: the core stopped on its own (%s); starting it again", p.output())
		for {
			next, err := p.launch()
			if err == nil && p.waitForPort(next) == nil {
				exited = next
				p.logf("xray: the core is running again")
				break
			}
			if p.isStopped() {
				return
			}
			if err == nil {
				// Started but never got as far as listening: end that run.
				p.kill()
				<-next
			}
			failures++
			if failures > restartGiveUp {
				p.logf("xray: the core cannot be started again (%s); giving up. Connections through it fail until the next connect", p.output())
				return
			}
			select {
			case <-time.After(delay):
			case <-p.stopSignal():
				return
			}
			delay = min(delay*2, restartMaxDelay)
		}
	}
}

func (p *Process) isStopped() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.stopped
}

// stopSignal is closed once Stop has been called. (Polled: Stop is rare and
// the supervisor only waits here between attempts.)
func (p *Process) stopSignal() <-chan struct{} {
	c := make(chan struct{})
	go func() {
		for !p.isStopped() {
			time.Sleep(100 * time.Millisecond)
		}
		close(c)
	}()
	return c
}

func (p *Process) kill() {
	p.mu.Lock()
	cmd := p.cmd
	p.mu.Unlock()
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}

func (p *Process) output() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.last) == 0 {
		return "it printed nothing"
	}
	return p.last[len(p.last)-1] // the earlier lines are its banner
}

// Stop ends the core and waits until it is gone.
func (p *Process) Stop() {
	p.mu.Lock()
	already := p.stopped
	p.stopped = true
	exited := p.exited
	p.mu.Unlock()
	if already {
		return
	}
	p.kill()
	if exited != nil {
		select {
		case <-exited:
		case <-time.After(5 * time.Second):
		}
	}
	select {
	case <-p.done:
	case <-time.After(5 * time.Second):
	}
}
