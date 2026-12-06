package main

import (
	"testing"

	"netro/internal/config"
)

// Every tray entry has a label in every language the interface comes in.
func TestTrayTextIsComplete(t *testing.T) {
	for _, lang := range config.Languages {
		text, ok := trayText[lang]
		if !ok {
			t.Errorf("%s: the tray has no texts", lang)
			continue
		}
		for key := range trayText["en"] {
			if text[key] == "" {
				t.Errorf("%s: no text for %q", lang, key)
			}
		}
		if len(text) != len(trayText["en"]) {
			t.Errorf("%s: %d entries, en has %d", lang, len(text), len(trayText["en"]))
		}
	}
	if len(trayText) != len(config.Languages) {
		t.Errorf("the tray has %d languages, the interface %d", len(trayText), len(config.Languages))
	}
}
