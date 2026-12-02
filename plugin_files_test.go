package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func readTexts(t *testing.T) map[string]map[string]string {
	t.Helper()
	texts := map[string]map[string]string{}
	for _, lang := range []string{"de", "en"} {
		b, err := os.ReadFile(filepath.Join("plugin", "i18n", lang+".json"))
		if err != nil {
			t.Fatal(err)
		}
		tx := map[string]string{}
		if err := json.Unmarshal(b, &tx); err != nil {
			t.Fatal(err)
		}
		texts[lang] = tx
	}
	return texts
}

func readFile(t *testing.T, parts ...string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(parts...))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestManifest(t *testing.T) {
	raw := readFile(t, "plugin", "plugin.yaml")
	got := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		line, _, _ = strings.Cut(line, "#")
		k, v, ok := strings.Cut(line, ":")
		if ok && !strings.HasPrefix(k, " ") {
			got[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	for k, v := range map[string]string{"id": "appletv", "name": "{de: Apple TV, en: Apple TV}", "protocol": "1",
		"executable": "plugin-appletv", "config_schema": "schema.json", "translations": "i18n"} {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	if !regexp.MustCompile(`^\d+\.\d+\.\d+$`).MatchString(got["version"]) {
		t.Errorf("version %q", got["version"])
	}
	for _, want := range []string{"element: appletv-page", "id: add", "element: appletv-add-page", "script: ui/appletv-page.js", "add_device:", "page: add"} {
		if !strings.Contains(raw, want) {
			t.Errorf("manifest lacks %q", want)
		}
	}
	actions := []string{"status", "list", "discover", "pair_start", "pair_finish", "pair_cancel", "remove"}
	if n := strings.Count(raw, "min: admin"); n != 2+len(actions) {
		t.Errorf("%d admin-only entries, want %d", n, 2+len(actions))
	}
	for _, bad := range []string{"min: control", "min: view", "builtin", "needs:"} {
		if strings.Contains(raw, bad) {
			t.Errorf("manifest has %q", bad)
		}
	}
	for _, a := range actions {
		if !strings.Contains(raw, "{id: "+a+", min: admin}") {
			t.Errorf("action %s missing or not admin-only", a)
		}
	}
}

func TestSchemaAndTexts(t *testing.T) {
	var s struct {
		Properties map[string]struct {
			Title   string `json:"title"`
			Min     int    `json:"minimum"`
			Max     int    `json:"maximum"`
			Default int    `json:"default"`
		} `json:"properties"`
	}
	if err := json.Unmarshal([]byte(readFile(t, "plugin", "schema.json")), &s); err != nil {
		t.Fatal(err)
	}
	p := s.Properties["poll_seconds"]
	if len(s.Properties) != 1 || p.Min != minPollSeconds || p.Max != maxPollSeconds || p.Default != defaultPollSeconds {
		t.Errorf("schema = %+v", s)
	}
	texts := readTexts(t)
	for lang, tx := range texts {
		if tx[p.Title] == "" {
			t.Errorf("%s: no text for %s", lang, p.Title)
		}
	}
	for k, v := range texts["de"] {
		if v == "" || texts["en"][k] == "" {
			t.Errorf("key %s: de %q, en %q", k, v, texts["en"][k])
		}
	}
	for k := range texts["en"] {
		if texts["de"][k] == "" {
			t.Errorf("key %s missing in de", k)
		}
	}
}

var keyPattern = regexp.MustCompile(`'(appletv\.(?:ui|add|val|err)\.[a-z_.]+)'`)

func TestPageTextsBothWays(t *testing.T) {
	js := readFile(t, "plugin", "ui", "appletv-page.js")
	used := map[string]bool{}
	for _, m := range keyPattern.FindAllStringSubmatch(js, -1) {
		used[m[1]] = true
	}
	if len(used) < 30 {
		t.Fatalf("found only %d keys", len(used))
	}
	for lang, tx := range readTexts(t) {
		for k := range used {
			if tx[k] == "" {
				t.Errorf("%s: no text for %s", lang, k)
			}
		}
		for k := range tx {
			dynamic := strings.HasPrefix(k, "appletv.err.") || strings.HasPrefix(k, "appletv.ui.status.") || strings.HasPrefix(k, "appletv.config.")
			if !used[k] && !dynamic {
				t.Errorf("%s: key %s is not used by the page", lang, k)
			}
		}
	}
	// every error code the Go code produces has a text
	code := regexp.MustCompile(`errCode\("(\w+)"`)
	var src string
	for _, f := range []string{"actions.go", "main.go"} {
		src += readFile(t, f)
	}
	for _, m := range code.FindAllStringSubmatch(src, -1) {
		for lang, tx := range readTexts(t) {
			if tx["appletv.err."+m[1]] == "" && m[1] != "unknown_action" {
				t.Errorf("%s: no text for error code %s", lang, m[1])
			}
		}
	}
}

// The page runs in a sandboxed iframe (allow-scripts only, opaque origin):
// no form submit, no window.top, no fetch except the guarded text fallback.
func TestPageWorksInSandbox(t *testing.T) {
	js := readFile(t, "plugin", "ui", "appletv-page.js")
	for _, bad := range []string{"createElement('form'", "el('form'", "addEventListener('submit'", "window.top", "window.parent", "parent.", "XMLHttpRequest", "localStorage", "document.cookie"} {
		if strings.Contains(js, bad) {
			t.Errorf("page uses %q, which does not work in the sandbox", bad)
		}
	}
	if n := strings.Count(js, "fetch("); n != 1 || !strings.Contains(js, "window.origin === 'null'") {
		t.Errorf("%d fetch calls, the only one must be the text fallback guarded against the sandbox", n)
	}
	if !strings.Contains(js, "window.smarthome.t") || strings.Index(js, "window.smarthome.t") > strings.Index(js, "texts[key]") {
		t.Error("window.smarthome.t must be asked before the fallback texts")
	}
	if !strings.Contains(js, "type: 'button'") || !strings.Contains(js, "ev.key === 'Enter'") {
		t.Error("buttons must be type=button and Enter handled by hand")
	}
	allowed := map[string]bool{"list": true, "remove": true, "discover": true, "pair_start": true, "pair_finish": true, "pair_cancel": true}
	for _, call := range regexp.MustCompile(`call\('(\w+)'`).FindAllStringSubmatch(js, -1) {
		if !allowed[call[1]] {
			t.Errorf("page calls action %q", call[1])
		}
	}
	if strings.Contains(js, "console.") {
		t.Error("page logs to the console (the PIN must not end up there)")
	}
}
