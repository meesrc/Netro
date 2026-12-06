package main

import (
	"sync"

	"github.com/wailsapp/wails/v3/pkg/application"
)

// The tray menu is native, so its text cannot come from the interface's
// dictionaries (frontend/js/lang). It has the same languages
// (config.Languages), side by side here.
var trayText = map[string]map[string]string{
	"en": {"show": "Show Netro", "connect": "Connect", "disconnect": "Disconnect", "quit": "Quit"},
	"zh": {"show": "显示 Netro", "connect": "连接", "disconnect": "断开连接", "quit": "退出"},
	"ja": {"show": "Netro を表示", "connect": "接続", "disconnect": "切断", "quit": "終了"},
	"ko": {"show": "Netro 표시", "connect": "연결", "disconnect": "연결 해제", "quit": "종료"},
	"ru": {"show": "Показать Netro", "connect": "Подключить", "disconnect": "Отключить", "quit": "Выход"},
	"fr": {"show": "Afficher Netro", "connect": "Connecter", "disconnect": "Déconnecter", "quit": "Quitter"},
	"de": {"show": "Netro anzeigen", "connect": "Verbinden", "disconnect": "Trennen", "quit": "Beenden"},
}

// trayMenu is the tray's menu together with what is needed to relabel it.
type trayMenu struct {
	mu    sync.Mutex
	tray  *application.SystemTray
	menu  *application.Menu
	items map[string]*application.MenuItem
	lang  string
}

// newTrayMenu builds the menu in lang. actions maps the keys of trayText to
// what the entries do.
func newTrayMenu(app *application.App, tray *application.SystemTray, lang string, actions map[string]func()) *trayMenu {
	text, ok := trayText[lang]
	if !ok {
		lang, text = "en", trayText["en"]
	}
	t := &trayMenu{tray: tray, menu: app.NewMenu(), items: map[string]*application.MenuItem{}, lang: lang}
	add := func(key string) {
		action := actions[key]
		t.items[key] = t.menu.Add(text[key]).OnClick(func(*application.Context) { action() })
	}
	add("show")
	t.menu.AddSeparator()
	add("connect")
	add("disconnect")
	t.menu.AddSeparator()
	add("quit")
	tray.SetMenu(t.menu)
	return t
}

// SetLanguage relabels the entries.
func (t *trayMenu) SetLanguage(lang string) {
	text, ok := trayText[lang]
	if !ok {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if lang == t.lang {
		return
	}
	t.lang = lang
	for key, item := range t.items {
		item.SetLabel(text[key])
	}
	// Handing the menu over again makes the tray rebuild what it shows from
	// the new labels, on the platforms where it keeps a copy.
	t.tray.SetMenu(t.menu)
}
