package main

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Code-Sphere-Development/HomeSphere/sdk/go/pluginsdk"
)

func loopbackOnly(a netip.Addr) bool { return a.IsLoopback() }

// responder answers every mDNS query with one Apple TV at 127.0.0.1:port.
func responder(t *testing.T, port int) *mdnsConfig {
	t.Helper()
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	go func() {
		buf := make([]byte, 2000)
		for {
			_, from, err := srv.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			srv.WriteToUDPAddrPort(response(t, [4]byte{127, 0, 0, 1}, "Wohnzimmer", "AppleTV11,1", "", uint16(port), true), from)
		}
	}()
	return &mdnsConfig{
		targets: func() []mdnsTarget { return []mdnsTarget{{addr: srv.LocalAddr().(*net.UDPAddr).AddrPort()}} },
		wait:    400 * time.Millisecond, allow: loopbackOnly,
	}
}

func newTestHandler(t *testing.T, dir string) (*handler, *recSink, context.CancelFunc) {
	t.Helper()
	out := newRecSink()
	h := &handler{dataDir: dir, allowHost: loopbackOnly, poll: 40 * time.Millisecond, retry: 20 * time.Millisecond, locale: "en"}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := h.start(ctx, out, nil); err != nil {
		t.Fatal(err)
	}
	return h, out, cancel
}

func act(t *testing.T, h *handler, action string, payload any) (map[string]any, error) {
	t.Helper()
	raw, _ := json.Marshal(payload)
	res, err := h.Action(context.Background(), action, raw)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(res, &m); err != nil {
		t.Fatal(err)
	}
	return m, nil
}

func errCodeOf(err error) string {
	if e, ok := err.(*pluginsdk.Error); ok {
		return e.Code
	}
	return ""
}

func storeFor(t *testing.T, f *fakeATV, c credentials) (string, deviceEntry) {
	t.Helper()
	dir := t.TempDir()
	e := entryFor("Wohnzimmer", "127.0.0.1", f.port(), "AppleTV11,1", "aa:bb:cc:dd:ee:ff", c)
	if err := (store{dir}).save([]deviceEntry{e}); err != nil {
		t.Fatal(err)
	}
	return dir, e
}

func TestRunnerStatesAndCommands(t *testing.T) {
	f := newFakeATV(t, "4321")
	creds := mustPair(t, f)
	dir, e := storeFor(t, f, creds)
	h, out, _ := newTestHandler(t, dir)
	id := e.extID()
	waitFor(t, "player on", func() bool {
		s, ok := out.state(id + "/player")
		return ok && s.avail == pluginsdk.Available && s.val["on"] == true
	})
	if s, _ := out.state(id + "/online"); s.val["on"] != true {
		t.Errorf("online = %+v", s)
	}
	waitFor(t, "media list", func() bool {
		d, _ := out.device(id)
		for _, c := range d.Capabilities {
			if c.Key == "player" {
				l, _ := c.Attributes["media_list"].([]map[string]any)
				return len(l) == 3 && l[0]["id"] == "com.apple.TVMusic" && l[1]["id"] == "com.netflix.Netflix" && l[1]["kind"] == "app" // sorted by name
			}
		}
		return false
	})
	d, _ := out.device(id)
	keys := map[string]string{}
	for _, c := range d.Capabilities {
		keys[c.Key] = c.Type
		if c.Key == "player" {
			if sc, _ := c.Attributes["supported_commands"].([]string); strings.Join(sc, ",") != "send_key,play_media" {
				t.Errorf("supported_commands = %v", c.Attributes["supported_commands"])
			}
			if ks, _ := c.Attributes["keys"].([]string); len(ks) != 10 || ks[4] != "select" {
				t.Errorf("keys = %v", c.Attributes["keys"])
			}
		}
	}
	for k, ty := range map[string]string{"player": "media_player", "online": "binary_sensor", "state": "sensor"} {
		if keys[k] != ty {
			t.Errorf("capability %s = %q, want %q", k, keys[k], ty)
		}
	}
	for _, k := range []string{"app", "ok", "volume_down", "up"} {
		if _, has := keys[k]; has {
			t.Errorf("capability %s must not exist any more", k)
		}
	}
	if d.Name != "Wohnzimmer" || d.Manufacturer != "Apple" {
		t.Errorf("device %+v", d)
	}
	ctx := context.Background()
	if err := h.Command(ctx, id+"/player", "turn_off", nil); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "player off", func() bool { s, _ := out.state(id + "/player"); return s.val["on"] == false })
	if s, _ := out.state(id + "/state"); s.val["value"] != "asleep" {
		t.Errorf("state = %+v", s)
	}
	if err := h.Command(ctx, id+"/player", "turn_on", nil); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "player on again", func() bool { s, _ := out.state(id + "/player"); return s.val["on"] == true })
	if err := h.Command(ctx, id+"/player", "send_key", map[string]any{"key": "select"}); err != nil {
		t.Fatal(err)
	}
	if err := h.Command(ctx, id+"/player", "play", nil); err != nil {
		t.Fatal(err)
	}
	log := strings.Join(f.hidLog(), " ")
	for _, want := range []string{"12:down 12:up", "13:down 13:up", "6:down 6:up", "14:down 14:up"} {
		if !strings.Contains(log, want) {
			t.Errorf("hid log %q lacks %q", log, want)
		}
	}
	if err := h.Command(ctx, id+"/player", "play_media", map[string]any{"id": "com.netflix.Netflix", "kind": "app"}); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	launched := append([]string(nil), f.launched...)
	f.mu.Unlock()
	if len(launched) != 1 || launched[0] != "com.netflix.Netflix" {
		t.Errorf("launched %v", launched)
	}
	if s, _ := out.state(id + "/player"); s.val["source"] != "com.netflix.Netflix" {
		t.Errorf("player state %+v", s)
	}
	for _, c := range []struct {
		cap, name string
		args      map[string]any
		code      string
	}{
		{"/player", "play_media", map[string]any{"id": "evil.app"}, "invalid_args"},
		{"/player", "play_media", map[string]any{"id": "com.netflix.Netflix", "kind": "playlist"}, "invalid_args"},
		{"/player", "send_key", map[string]any{"key": "power"}, "invalid_args"},
		{"/player", "select_source", map[string]any{"source": "x"}, "unsupported"},
		{"/player", "mute", map[string]any{"muted": true}, "unsupported"},
		{"/app", "turn_on", nil, "invalid_args"},
		{"/player", "next", nil, "unsupported"},
		{"/player", "set_volume", map[string]any{"value": 10.0}, "unsupported"},
		{"/ok", "press", nil, "invalid_args"},
		{"/nothing", "press", nil, "invalid_args"},
	} {
		if err := h.Command(ctx, id+c.cap, c.name, c.args); errCodeOf(err) != c.code {
			t.Errorf("%s %s: err = %v, want code %s", c.cap, c.name, err, c.code)
		}
	}
	if errCodeOf(h.Command(ctx, "other/player", "turn_on", nil)) != "invalid_args" {
		t.Error("foreign capability accepted")
	}
	if strings.Contains(out.allLogs(), hexOf(creds.Seed)) {
		t.Error("key in the log")
	}
}

func TestUnavailableAndReconnect(t *testing.T) {
	f := newFakeATV(t, "4321")
	creds := mustPair(t, f)
	dir, e := storeFor(t, f, creds)
	h, out, _ := newTestHandler(t, dir)
	id := e.extID()
	waitFor(t, "online", func() bool { s, _ := out.state(id + "/player"); return s.avail == pluginsdk.Available })
	// listener gone: repeated failures, one warning
	f.ln.Close()
	f.dropConns()
	waitFor(t, "unavailable", func() bool {
		s, _ := out.state(id + "/player")
		return s.avail == pluginsdk.Unavailable && s.reason == pluginsdk.ReasonNoResponse
	})
	time.Sleep(300 * time.Millisecond)
	if s, _ := out.state(id + "/online"); s.val["on"] != false {
		t.Errorf("online = %+v", s)
	}
	if err := h.Command(context.Background(), id+"/player", "send_key", map[string]any{"key": "up"}); err != pluginsdk.ErrUnavailable {
		t.Errorf("command while down: %v", err)
	}
	out.mu.Lock()
	warns := 0
	for _, l := range out.logs {
		if strings.HasPrefix(l, "warn") && strings.Contains(l, "not reachable") {
			warns++
		}
	}
	out.mu.Unlock()
	if warns != 1 {
		t.Errorf("%d warnings, want 1", warns)
	}
	if lst, _ := act(t, h, "list", nil); lst["devices"].([]any)[0].(map[string]any)["online"] != false {
		t.Errorf("list = %v", lst)
	}
}

func TestReconnectAfterDrop(t *testing.T) {
	f := newFakeATV(t, "4321")
	creds := mustPair(t, f)
	dir, e := storeFor(t, f, creds)
	_, out, _ := newTestHandler(t, dir)
	id := e.extID()
	waitFor(t, "online", func() bool { s, _ := out.state(id + "/player"); return s.avail == pluginsdk.Available })
	f.dropConns()
	waitFor(t, "second verify", func() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.verifies >= 2 })
	f.setAttention(statusScreensaver)
	waitFor(t, "screensaver is off", func() bool {
		s, _ := out.state(id + "/player")
		return s.avail == pluginsdk.Available && s.val["on"] == false
	})
}

func TestRelocateAfterAddressChange(t *testing.T) {
	f := newFakeATV(t, "4321")
	creds := mustPair(t, f)
	dir := t.TempDir()
	dead, _ := net.Listen("tcp", "127.0.0.1:0")
	deadPort := dead.Addr().(*net.TCPAddr).Port
	dead.Close()
	e := entryFor("Wohnzimmer", "127.0.0.1", deadPort, "AppleTV11,1", "aa:bb:cc:dd:ee:ff", creds)
	(store{dir}).save([]deviceEntry{e})
	out := newRecSink()
	h := &handler{dataDir: dir, allowHost: loopbackOnly, poll: 40 * time.Millisecond, retry: 10 * time.Millisecond, mdns: responder(t, f.port())}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.start(ctx, out, nil)
	waitFor(t, "connected on the new port", func() bool { s, _ := out.state(e.extID() + "/player"); return s.avail == pluginsdk.Available })
	l, err := store{dir}.load()
	if err != nil || len(l) != 1 || l[0].Port != f.port() {
		t.Errorf("stored %+v %v", l, err)
	}
}

func TestPairingActions(t *testing.T) {
	f := newFakeATV(t, "4321")
	dir := t.TempDir()
	h, out, _ := newTestHandler(t, dir)
	h.mdns = responder(t, f.port())

	res, err := act(t, h, "discover", nil)
	if err != nil {
		t.Fatal(err)
	}
	devs := res["devices"].([]any)
	if len(devs) != 1 || devs[0].(map[string]any)["name"] != "Wohnzimmer" || devs[0].(map[string]any)["paired"] != false {
		t.Fatalf("discover = %v", res)
	}
	d := devs[0].(map[string]any)
	start := map[string]any{"host": d["host"], "port": d["port"], "name": d["name"], "model": d["model"], "mac": d["mac"]}

	// validation
	for _, bad := range []map[string]any{{"host": "8.8.8.8", "port": 1}, {"host": "example.org", "port": 1}, {"host": "::1", "port": 1}} {
		if _, err := act(t, h, "pair_start", bad); errCodeOf(err) != "invalid_host" {
			t.Errorf("%v: %v", bad, err)
		}
	}
	if _, err := act(t, h, "pair_start", map[string]any{"host": "127.0.0.1", "port": 70000}); errCodeOf(err) != "invalid_args" {
		t.Errorf("port: %v", err)
	}
	if _, err := act(t, h, "pair_start", map[string]any{"host": "127.0.0.1", "extra": 1}); errCodeOf(err) != "invalid_args" {
		t.Errorf("unknown field: %v", err)
	}

	// wrong PIN: error, and the session is consumed
	r, err := act(t, h, "pair_start", start)
	if err != nil {
		t.Fatal(err)
	}
	sess := r["session"].(string)
	if _, err := act(t, h, "pair_finish", map[string]any{"session": sess, "pin": "12a"}); errCodeOf(err) != "invalid_pin" {
		t.Errorf("bad pin: %v", err)
	}
	if _, err := act(t, h, "pair_finish", map[string]any{"session": sess, "pin": "1111"}); errCodeOf(err) != "wrong_pin" {
		t.Errorf("wrong pin: %v", err)
	}
	if _, err := act(t, h, "pair_finish", map[string]any{"session": sess, "pin": "4321"}); errCodeOf(err) != "session_expired" {
		t.Errorf("reused session: %v", err)
	}
	if l, _ := (store{dir}).load(); len(l) != 0 {
		t.Error("stored after a failed pairing")
	}

	// cancel
	r, _ = act(t, h, "pair_start", start)
	act(t, h, "pair_cancel", map[string]any{"session": r["session"]})
	if st, _ := act(t, h, "status", nil); st["pairing"] != float64(0) {
		t.Errorf("status = %v", st)
	}

	// success
	r, err = act(t, h, "pair_start", start)
	if err != nil {
		t.Fatal(err)
	}
	fin, err := act(t, h, "pair_finish", map[string]any{"session": r["session"], "pin": "4321", "name": "Kino"})
	if err != nil {
		t.Fatal(err)
	}
	if fin["name"] != "Kino" || fin["id"] != f.id {
		t.Errorf("finish = %v", fin)
	}
	waitFor(t, "device reported", func() bool {
		_, ok := out.device("atv-" + strings.ToLower(strings.ReplaceAll(f.id, "-", "-")))
		return ok
	})

	lst, _ := act(t, h, "list", nil)
	raw, _ := json.Marshal(lst)
	st, err := os.Stat(filepath.Join(dir, devicesFile))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("devices.json: %v %v", st, err)
	}
	stored, _ := store{dir}.load()
	if len(stored) != 1 || stored[0].Name != "Kino" {
		t.Fatalf("stored %+v", stored)
	}
	// secrets never in results or logs
	for _, secret := range []string{stored[0].Seed, stored[0].LTPK, "4321"} {
		if strings.Contains(string(raw), secret) || strings.Contains(out.allLogs(), secret) || strings.Contains(string(fin2(fin)), secret) {
			t.Errorf("secret %q leaked", secret[:4])
		}
	}
	if res, _ := act(t, h, "discover", nil); res["devices"].([]any)[0].(map[string]any)["paired"] != true {
		t.Errorf("discover does not mark the paired device")
	}

	// persistence round trip: a new handler starts the stored Apple TV
	h2, out2, _ := newTestHandler(t, dir)
	waitFor(t, "restored device online", func() bool { s, _ := out2.state(stored[0].extID() + "/player"); return s.avail == pluginsdk.Available })
	_ = h2

	// remove
	if _, err := act(t, h, "remove", map[string]any{"id": "nope"}); errCodeOf(err) != "not_found" {
		t.Errorf("remove unknown: %v", err)
	}
	if _, err := act(t, h, "remove", map[string]any{"id": f.id}); err != nil {
		t.Fatal(err)
	}
	if len(out.removed) != 1 {
		t.Errorf("removed %v", out.removed)
	}
	if l, _ := (store{dir}).load(); len(l) != 0 {
		t.Error("still stored")
	}
	if _, err := h.Action(context.Background(), "bogus", nil); errCodeOf(err) != "unknown_action" {
		t.Errorf("unknown action: %v", err)
	}
}

func fin2(m map[string]any) []byte { b, _ := json.Marshal(m); return b }

func TestPairStartUnreachable(t *testing.T) {
	h, _, _ := newTestHandler(t, t.TempDir())
	dead, _ := net.Listen("tcp", "127.0.0.1:0")
	port := dead.Addr().(*net.TCPAddr).Port
	dead.Close()
	if _, err := act(t, h, "pair_start", map[string]any{"host": "127.0.0.1", "port": port}); errCodeOf(err) != "unreachable" {
		t.Errorf("err = %v", err)
	}
	// manual entry without a port and nobody announcing it
	h.mdns = &mdnsConfig{targets: func() []mdnsTarget { return []mdnsTarget{{addr: netip.MustParseAddrPort("127.0.0.1:9")}} }, wait: 200 * time.Millisecond, allow: loopbackOnly}
	if _, err := act(t, h, "pair_start", map[string]any{"host": "127.0.0.1"}); errCodeOf(err) != "not_found" {
		t.Errorf("manual: %v", err)
	}
}

func TestConfigChangedRestartsWithPoll(t *testing.T) {
	h, _, _ := newTestHandler(t, t.TempDir())
	if err := h.ConfigChanged(context.Background(), json.RawMessage(`{"poll_seconds": 99999}`)); err == nil {
		t.Error("invalid configuration accepted")
	}
	if err := h.ConfigChanged(context.Background(), json.RawMessage(`{"poll_seconds": 20}`)); err != nil || h.cfg.PollSeconds != 20 {
		t.Errorf("%v %+v", err, h.cfg)
	}
}
