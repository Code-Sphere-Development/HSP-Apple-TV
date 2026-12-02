package main

import "strings"

// defaultLocale is used when the core sends no or an unknown language.
const defaultLocale = "de"

// normalizeLocale reduces the system language sent by the core ("de", "en",
// perhaps "de-DE") to a supported one; anything else becomes "de".
func normalizeLocale(locale string) string {
	l := strings.ToLower(strings.TrimSpace(locale))
	if i := strings.IndexAny(l, "-_"); i > 0 {
		l = l[:i]
	}
	if l == "de" || l == "en" {
		return l
	}
	return defaultLocale
}

// pick returns the German or the English text, by locale.
func pick(locale, de, en string) string {
	if normalizeLocale(locale) == "en" {
		return en
	}
	return de
}

// capNames are the capability names by key: {de, en}.
var capNames = map[string][2]string{
	"player":      {"Apple TV", "Apple TV"},
	"online":      {"Verbunden", "Connected"},
	"app":         {"App starten", "Launch app"},
	"up":          {"Hoch", "Up"},
	"down":        {"Runter", "Down"},
	"left":        {"Links", "Left"},
	"right":       {"Rechts", "Right"},
	"ok":          {"OK", "OK"},
	"menu":        {"Zurück (Menü)", "Back (Menu)"},
	"home":        {"Home", "Home"},
	"play_pause":  {"Wiedergabe/Pause", "Play/Pause"},
	"volume_up":   {"Lauter", "Volume up"},
	"volume_down": {"Leiser", "Volume down"},
	"state":       {"Anzeigezustand", "Display state"},
	"address":     {"Adresse", "Address"},
	"model":       {"Modell", "Model"},
}

// capName is the name of the capability with the key in the locale.
func capName(locale, key string) string {
	n := capNames[key]
	return pick(locale, n[0], n[1])
}

// stateLabels are value_labels of the display state sensor: raw value -> {de, en}.
var stateLabels = map[string][2]string{
	"unknown":     {"Unbekannt", "Unknown"},
	"asleep":      {"Schläft", "Asleep"},
	"screensaver": {"Bildschirmschoner", "Screensaver"},
	"awake":       {"Wach", "Awake"},
	"idle":        {"Inaktiv", "Idle"},
}

func stateLabelMap(locale string) map[string]string {
	out := map[string]string{}
	for k, v := range stateLabels {
		out[k] = pick(locale, v[0], v[1])
	}
	return out
}
