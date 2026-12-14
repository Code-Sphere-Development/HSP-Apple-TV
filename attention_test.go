package main

import (
	"context"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Code-Sphere-Development/HomeSphere/sdk/go/pluginsdk"
)

func hasInterest(f *fakeATV) bool {
	for _, e := range f.eventLog() {
		if e["_i"] == "_interest" {
			return true
		}
	}
	return false
}

func TestStartSessionRegistersForStatusEvents(t *testing.T) {
	f := newFakeATV(t, "4321")
	creds := mustPair(t, f)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c, err := connectCompanion(ctx, defaultDial, "127.0.0.1", f.port(), creds)
	if err != nil {
		t.Fatal(err)
	}
	e := entryFor("x", "127.0.0.1", f.port(), "", "", creds)
	if err := c.startSession(ctx, "Test", e.identity()); err != nil {
		t.Fatal(err)
	}
	if got, want := f.requestLog(), []string{"_systemInfo", "_touchStart", "_sessionStart", "TVRCSessionStart"}; !reflect.DeepEqual(got, want) {
		t.Errorf("requests = %v, want %v", got, want)
	}
	waitFor(t, "_interest", func() bool { return hasInterest(f) })
	ev := f.eventLog()[0]
	if ev["_t"] != int64(msgEvent) {
		t.Errorf("_interest is not an event: %v", ev)
	}
	if _, has := ev["_x"]; has {
		t.Error("an event carries no _x")
	}
	reg, _ := ev["_c"].(map[string]any)["_regEvents"].([]any)
	if !reflect.DeepEqual(reg, []any{"_iMC", "SystemStatus", "TVSystemStatus"}) {
		t.Errorf("_regEvents = %v", reg)
	}
	f.mu.Lock()
	si := f.sysInfo
	f.mu.Unlock()
	if si["_idsID"] != creds.ClientID {
		t.Errorf("_idsID = %v, want the client id", si["_idsID"])
	}
	if i, _ := si["_i"].(string); i == "" || i == "cafecafecafe" {
		t.Errorf("_i = %v", si["_i"])
	}
	if p, _ := si["_pubID"].(string); !regexp.MustCompile(`^([0-9A-F]{2}:){5}[0-9A-F]{2}$`).MatchString(p) {
		t.Errorf("_pubID = %v", si["_pubID"])
	}
}

func TestIdentityDerivedAndStored(t *testing.T) {
	old := deviceEntry{ClientID: "CLIENT-1"}
	a, b := old.identity(), old.identity()
	if a != b || a.DeviceID == "" || a.PubID == "" || a.IdsID != "CLIENT-1" {
		t.Errorf("derived identity not stable: %+v %+v", a, b)
	}
	creds := credentials{ClientID: "CLIENT-1", Seed: make([]byte, 32), AccessoryID: "A", AccessoryLTPK: make([]byte, 32)}
	e1, e2 := entryFor("a", "h", 1, "", "", creds), entryFor("a", "h", 1, "", "", creds)
	if e1.DeviceID == "" || e1.PubID == "" || e1.DeviceID == e2.DeviceID {
		t.Errorf("new entries get random ids: %+v %+v", e1, e2)
	}
	if got := e1.identity(); got.DeviceID != e1.DeviceID || got.PubID != e1.PubID {
		t.Errorf("stored identity not used: %+v", got)
	}
}

func TestEventsWithoutAttentionAnswer(t *testing.T) {
	f := newFakeATV(t, "4321")
	f.noAttention = true
	creds := mustPair(t, f)
	dir, e := storeFor(t, f, creds)
	h, out, _ := newTestHandler(t, dir)
	id := e.extID()
	waitFor(t, "interest", func() bool { return hasInterest(f) })
	// no answer to FetchAttentionState, no state yet: available with unknown state
	waitFor(t, "online", func() bool { s, _ := out.state(id + "/online"); return s.val["on"] == true })
	f.push("TVSystemStatus", map[string]any{"state": 3})
	waitFor(t, "player on", func() bool {
		s, _ := out.state(id + "/player")
		return s.avail == pluginsdk.Available && s.val["on"] == true
	})
	f.push("SystemStatus", map[string]any{"state": 1})
	waitFor(t, "player off", func() bool {
		s, _ := out.state(id + "/player")
		return s.avail == pluginsdk.Available && s.val["on"] == false
	})
	// broken events change nothing
	f.push("SystemStatus", map[string]any{"state": "x"})
	f.push("SystemStatus", map[string]any{"state": 99})
	f.push("SystemStatus", "garbage")
	f.push("TVSystemStatus", nil)
	f.push("Other", map[string]any{"state": 3})
	f.push("TVSystemStatus", map[string]any{"state": 4})
	waitFor(t, "idle is on", func() bool { s, _ := out.state(id + "/player"); return s.val["on"] == true })
	f.push("SystemStatus", map[string]any{"state": 2})
	waitFor(t, "screensaver", func() bool { s, _ := out.state(id + "/state"); return s.val["value"] == "screensaver" })

	if err := h.Command(context.Background(), id+"/player", "send_key", map[string]any{"key": "select"}); err != nil {
		t.Fatal(err)
	}
	if got := f.hidLog(); !reflect.DeepEqual(got, []string{"6:down", "6:up"}) {
		t.Errorf("hid = %v", got)
	}
	f.mu.Lock()
	v := f.verifies
	f.mu.Unlock()
	logs := out.allLogs()
	if v != 1 || strings.Contains(logs, "not reachable") {
		t.Errorf("connection was torn down: verifies=%d logs=%s", v, logs)
	}
}

func TestUnansweredQueryLoggedOnceKeepsPlayerUnknown(t *testing.T) {
	f := newFakeATV(t, "4321")
	f.noAttention = true
	creds := mustPair(t, f)
	dir, e := storeFor(t, f, creds)
	_, out, _ := newTestHandler(t, dir)
	id := e.extID()
	// the first query times out after requestTimeout
	deadline := time.Now().Add(requestTimeout + 4*time.Second)
	for s, _ := out.state(id + "/player"); s.avail != pluginsdk.Unknown; s, _ = out.state(id + "/player") {
		if time.Now().After(deadline) {
			t.Fatal("player did not become unknown")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if n := strings.Count(out.allLogs(), "FetchAttentionState not answered, using status events"); n != 1 {
		t.Errorf("logged %d times", n)
	}
}

func TestAnsweredAttentionStateStillWorks(t *testing.T) {
	f := newFakeATV(t, "4321")
	creds := mustPair(t, f)
	dir, e := storeFor(t, f, creds)
	_, out, _ := newTestHandler(t, dir)
	id := e.extID()
	waitFor(t, "on", func() bool { s, _ := out.state(id + "/player"); return s.val["on"] == true })
	f.setAttention(statusAsleep)
	waitFor(t, "off by polling", func() bool { s, _ := out.state(id + "/player"); return s.val["on"] == false })
	if strings.Contains(out.allLogs(), "not answered") {
		t.Error("answered queries must not log the fallback")
	}
}

func TestDeadConnectionStillReconnects(t *testing.T) {
	f := newFakeATV(t, "4321")
	f.noAttention = true
	creds := mustPair(t, f)
	dir, e := storeFor(t, f, creds)
	_, out, _ := newTestHandler(t, dir)
	id := e.extID()
	waitFor(t, "interest", func() bool { return hasInterest(f) })
	waitFor(t, "online", func() bool { s, _ := out.state(id + "/online"); return s.val["on"] == true })
	f.dropConns()
	waitFor(t, "unavailable", func() bool { s, _ := out.state(id + "/online"); return s.val["on"] == false })
	waitFor(t, "second verify", func() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.verifies >= 2 })
	if !strings.Contains(out.allLogs(), "not reachable") {
		t.Error("no unreachable log after the drop")
	}
}

func TestPollGapStretches(t *testing.T) {
	r := &runner{poll: 15 * time.Second}
	if r.pollGap(0) != 15*time.Second || r.pollGap(1) != 30*time.Second || r.pollGap(5) != maxPollGap {
		t.Errorf("gaps %v %v %v", r.pollGap(0), r.pollGap(1), r.pollGap(5))
	}
	r.poll = 90 * time.Second
	if r.pollGap(3) != 90*time.Second {
		t.Errorf("a longer poll interval is kept: %v", r.pollGap(3))
	}
}
