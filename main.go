package main

import (
	_ "embed"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"

	"netro/internal/config"
	"netro/internal/logx"
	"netro/internal/service"
	"netro/internal/singleton"
)

//go:embed build/appicon.png
var trayIcon []byte

func init() {
	// Declares the payload type of each event the backend emits.
	application.RegisterEvent[service.Status](service.EventStatus)
	application.RegisterEvent[logx.Entry](service.EventLog)
}

func main() {
	options := webFlags(os.Args[1:])
	web := options.web
	if web {
		attachConsole() // so that what is printed is seen in the terminal it was started from
	}
	dataDir, err := config.DataDir()
	if err != nil {
		log.Fatal(err)
	}
	// One running copy for each data folder, window or web interface alike.
	// A second one brings the first to the front and leaves.
	instance, err := singleton.Acquire(dataDir)
	if errors.Is(err, singleton.ErrRunning) {
		answered := singleton.Wake(dataDir)
		if web {
			fmt.Println("Netro is already running; it was asked to show itself.")
		}
		if !answered {
			os.Exit(1)
		}
		return
	}
	defer instance.Release()

	svc, err := service.New()
	if err != nil {
		log.Fatal(err)
	}
	// Restarting with administrator rights hands the place over to the new copy.
	svc.ReleaseInstance, svc.ReclaimInstance = instance.Release, instance.Reclaim
	if web {
		// The interface in a web browser: no window, no tray (web.go).
		if err := runWeb(svc, instance, dataDir, options); err != nil {
			instance.Release()
			log.Fatal(err)
		}
		return
	}

	// WebView2 does not run without a profile folder. Keep it in the portable
	// data folder, instead of the default %APPDATA%\netro.exe, and keep it
	// small: the app stores nothing in it, so the caches that make it grow
	// (compiled shaders, the HTTP cache, downloaded browser components) are
	// switched off or capped. The other platforms ignore these options.

	app := application.New(application.Options{
		Name:        "Netro",
		Description: "Modern cross-platform proxy client",
		Services: []application.Service{
			application.NewService(svc),
		},
		Assets: application.AssetOptions{
			Handler: application.AssetFileServerFS(frontendAssets()),
		},
		Windows: application.WindowsOptions{
			WebviewUserDataPath:   filepath.Join(dataDir, "webview"),
			AdditionalBrowserArgs: []string{"--disable-gpu-shader-disk-cache", "--disk-cache-size=1048576", "--disable-component-update"},
			// The app lives on in the tray after its window is gone (see
			// freeWindowInTray).
			DisableQuitOnLastWindowClosed: true,
		},
		Mac: application.MacOptions{
			// Keep running in the menu bar after the window is closed.
			ApplicationShouldTerminateAfterLastWindowClosed: false,
		},
	})
	svc.Emit = func(name string, data any) { app.Event.Emit(name, data) }
	svc.Quit = app.Quit
	svc.PickDir = func() (string, error) {
		return app.Dialog.OpenFile().CanChooseDirectories(true).CanChooseFiles(false).PromptForSingleSelection()
	}

	// The window. Where freeWindowInTray is set, closing it lets it go
	// together with the web view behind it, which is most of the memory the
	// app uses, and the tray makes a new one when it is asked for; the
	// interface then loads what it shows from the service again. Elsewhere
	// closing only hides it.
	//
	// The tray calls showWindow on the UI thread, and making a window runs a
	// nested message loop there while WebView2 starts, which can deliver a
	// second tray click (a double-click is two) into the same thread before
	// the first call returns. So no lock is held while a window is made: a
	// call that comes while one is being made returns, and the window being
	// made is shown by the call that makes it.
	var (
		windowMu sync.Mutex
		window   *application.WebviewWindow
		opening  bool
		// closed while it was being made, before it became window
		closedEarly bool
	)
	newWindow := func() *application.WebviewWindow {
		w := app.Window.NewWithOptions(application.WebviewWindowOptions{
			Title:     "Netro",
			Width:     1040,
			Height:    700,
			MinWidth:  880,
			MinHeight: 580,
			Mac: application.MacWindow{
				InvisibleTitleBarHeight: 44,
				Backdrop:                application.MacBackdropTranslucent,
				TitleBar:                application.MacTitleBarHiddenInset,
			},
			BackgroundColour: application.NewRGB(238, 247, 250),
			URL:              "/",
		})
		if closeToTray {
			// Closing the window keeps the proxy running; quit from the tray.
			w.RegisterHook(events.Common.WindowClosing, func(e *application.WindowEvent) {
				if freeWindowInTray {
					windowMu.Lock()
					if window == w {
						window = nil
					} else if opening {
						closedEarly = true
					}
					windowMu.Unlock()
					return
				}
				w.Hide()
				e.Cancel()
			})
		}
		return w
	}
	window = newWindow()

	showWindow := func() {
		windowMu.Lock()
		w := window
		if w == nil {
			if opening {
				windowMu.Unlock()
				return
			}
			opening, closedEarly = true, false
			windowMu.Unlock()
			w = newWindow()
			windowMu.Lock()
			opening = false
			if closedEarly {
				windowMu.Unlock()
				return
			}
			window = w
		}
		windowMu.Unlock()
		w.Show()
		w.Focus()
	}

	tray := app.SystemTray.New()
	tray.SetIcon(trayIcon)
	tray.SetTooltip("Netro")
	// In the chosen language from the start; with "follow the system" the
	// interface says which one that is as soon as it has loaded.
	menu := newTrayMenu(app, tray, svc.GetConfig().Settings.Language, map[string]func(){
		"show":       showWindow,
		"connect":    func() { _ = svc.Connect() },
		"disconnect": func() { _ = svc.Disconnect() },
		"quit":       app.Quit,
	})
	svc.OnLanguage = menu.SetLanguage
	tray.OnClick(showWindow)
	instance.OnWake(showWindow)

	// app.Run blocks until the app exits; ServiceShutdown then restores the
	// system proxy and removes the TUN routes.
	if err := app.Run(); err != nil {
		instance.Release()
		log.Fatal(err)
	}
}
