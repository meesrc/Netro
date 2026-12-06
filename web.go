package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"

	"netro/internal/service"
	"netro/internal/singleton"
	"netro/internal/webui"
)

// defaultWebAddr is where "netro -web" listens: this machine only.
const defaultWebAddr = "127.0.0.1:7899"

// webFlags reads the command line. Started without arguments (a double
// click) the program is the desktop app; with -web it serves its interface
// to a web browser instead:
//
//	netro -web                        on 127.0.0.1:7899
//	netro -web -listen 0.0.0.0:7899   also for other machines
//	netro -web -no-browser            without opening a browser
//	netro -web -host proxy.example    behind a reverse proxy on this machine
//	                                  that is reached by that name
//
// Read by hand, not with the flag package: the system may pass arguments of
// its own to a desktop app, which must not stop it from starting.
func webFlags(args []string) (o webOptions) {
	web, listen, open := false, defaultWebAddr, true
	defer func() { o.web, o.listen, o.open = web, listen, open }()
	for i := 0; i < len(args); i++ {
		name, value, hasValue := strings.Cut(strings.TrimLeft(args[i], "-"), "=")
		if !strings.HasPrefix(args[i], "-") {
			continue
		}
		switch name {
		case "web":
			web = !hasValue || value != "false"
		case "no-browser":
			open = false
		case "host":
			if !hasValue && i+1 < len(args) {
				i++
				value = args[i]
			}
			if value != "" {
				o.hosts = append(o.hosts, strings.ToLower(value))
			}
		case "listen":
			if !hasValue && i+1 < len(args) {
				i++
				value = args[i]
			}
			if value != "" {
				listen = value
			}
		}
	}
	return o
}

// webOptions is the command line of the web interface.
type webOptions struct {
	web    bool
	listen string
	open   bool
	hosts  []string // names it is reached by through a reverse proxy
}

// runWeb runs the program without its window: the interface is served over
// HTTP until the program is told to stop (Ctrl+C, a termination signal, or
// "Quit" in the interface), and the network is restored on the way out as
// when the desktop app exits.
func runWeb(svc *service.Service, instance *singleton.Lock, dataDir string, o webOptions) error {
	listen, open := o.listen, o.open
	server, err := webui.New(svc, frontendAssets(), filepath.Join(dataDir, "web-token"), service.LoginGate(svc))
	if err != nil {
		return err
	}
	server.Hosts = o.hosts
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return fmt.Errorf("the web interface cannot listen on %s: %w", listen, err)
	}
	stop := make(chan struct{})
	svc.Web = true
	svc.Emit = server.Emit
	svc.Quit = sync.OnceFunc(func() { close(stop) })
	if err := svc.ServiceStartup(context.Background(), application.ServiceOptions{}); err != nil {
		return err
	}

	httpServer := &http.Server{Handler: server, ReadHeaderTimeout: 10 * time.Second}
	failed := make(chan error, 1)
	go func() {
		if err := httpServer.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
			failed <- err
		}
	}()

	// The address to open: with the name of this machine when it listens on
	// all of them.
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	local := true
	if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		host, local = "127.0.0.1", false
	} else if ip != nil && !ip.IsLoopback() {
		local = false
	}
	address := server.URL(net.JoinHostPort(host, port))
	fmt.Printf("\nNetro %s: the web interface is at\n\n    %s\n\n", service.Version, address)
	if !local {
		fmt.Println("It can be reached from other machines, over plain HTTP: whoever has this address controls the proxy. Use it on networks you trust.")
	}
	fmt.Println("Press Ctrl+C here, or choose Quit in the interface, to stop.")
	// Started again, by a double click or from a terminal: the page is opened.
	instance.OnWake(func() {
		again := server.URL(net.JoinHostPort(host, port))
		fmt.Printf("Started again: the web interface is at %s\n", again)
		if open {
			_ = openBrowser(again)
		}
	})
	if open {
		if err := openBrowser(address); err != nil && local {
			fmt.Println("(The browser could not be opened from here; open the address by hand.)")
		}
	}

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	select {
	case <-signals:
	case <-stop:
	case err = <-failed:
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(ctx)
	// Essential, as in the desktop app: the system proxy and the TUN routes
	// must not outlive the process.
	if stopErr := svc.ServiceShutdown(); err == nil {
		err = stopErr
	}
	return err
}
