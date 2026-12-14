package main

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Code-Sphere-Development/HomeSphere/sdk/go/pluginsdk"
)

// sink is what the plugin reports to (the SDK client).
type sink interface {
	UpsertDevice(pluginsdk.Device) error
	RemoveDevice(extID string) error
	StateWithReason(extCapID string, avail pluginsdk.Availability, reason string, reported any) error
	Logf(level, format string, args ...any)
}

const (
	appsEvery   = 10 * time.Minute
	relocateGap = time.Minute
	maxApps     = 200
)

// remoteKeys are the keys send_key accepts, in display order: key name (the
// core's names first, then additional ones) -> HID code.
var remoteKeys = []struct {
	key string
	hid int
}{
	{"up", hidUp}, {"down", hidDown}, {"left", hidLeft}, {"right", hidRight}, {"select", hidSelect},
	{"menu", hidMenu}, {"home", hidHome}, {"play_pause", hidPlayPause},
	{"volume_up", hidVolumeUp}, {"volume_down", hidVolumeDown},
}

// keyNames lists the key names in display order (attribute "keys").
func keyNames() []string {
	out := make([]string, 0, len(remoteKeys))
	for _, k := range remoteKeys {
		out = append(out, k.key)
	}
	return out
}

// runner keeps the connection to one Apple TV: connects (and reconnects with
// backoff), polls the display state and executes commands.
type runner struct {
	e      deviceEntry
	creds  credentials
	out    sink
	locale string
	dial   dialFunc
	poll   time.Duration
	retry  time.Duration // first reconnect delay (doubles up to 12x)
	// relocate looks for the Apple TV after repeated failures; it returns the
	// current address if it is found.
	relocate func(ctx context.Context, e deviceEntry) (host string, port int, ok bool)
	moved    func(id, host string, port int) // persists a new address

	mu         sync.Mutex
	conn       *companion
	reachable  *bool // nil until the first attempt
	apps       []app // sorted by name
	lastApp    string
	status     int
	eventsOnly bool // FetchAttentionState is not answered; events carry the state
	nudge      chan struct{}
}

func newRunner(e deviceEntry, c credentials, out sink, locale string) *runner {
	return &runner{e: e, creds: c, out: out, locale: locale, dial: defaultDial, poll: defaultPollSeconds * time.Second,
		retry: 5 * time.Second, nudge: make(chan struct{}, 1), status: -1}
}

func (r *runner) id() string { return r.e.extID() }

func (r *runner) capID(key string) string { return r.id() + "/" + key }

func (r *runner) device() pluginsdk.Device {
	name := func(k string) string { return capName(r.locale, k) }
	playerAttrs := map[string]any{
		"supported_commands": []string{"send_key", "play_media"},
		"keys":               keyNames(),
	}
	if len(r.apps) > 0 {
		list := make([]map[string]any, 0, len(r.apps))
		for _, a := range r.apps {
			list = append(list, map[string]any{"id": a.ID, "name": a.Name, "kind": "app"})
		}
		playerAttrs["media_list"] = list
	}
	caps := []pluginsdk.Capability{
		{ExternalID: r.capID("player"), Key: "player", Name: name("player"), Type: pluginsdk.TypeMediaPlayer, ConfirmsState: true, Attributes: playerAttrs},
		{ExternalID: r.capID("online"), Key: "online", Name: name("online"), Type: pluginsdk.TypeBinarySensor, DisplayHint: "connectivity"},
	}
	caps = append(caps,
		pluginsdk.Capability{ExternalID: r.capID("state"), Key: "state", Name: name("state"), Type: pluginsdk.TypeSensor, Diagnostic: true,
			Attributes: map[string]any{"value_labels": stateLabelMap(r.locale)}},
		pluginsdk.Capability{ExternalID: r.capID("address"), Key: "address", Name: name("address"), Type: pluginsdk.TypeSensor, Diagnostic: true},
		pluginsdk.Capability{ExternalID: r.capID("model"), Key: "model", Name: name("model"), Type: pluginsdk.TypeSensor, Diagnostic: true})
	ids := []pluginsdk.Identifier{{Kind: "ip", Value: r.e.Host}, {Kind: "name", Value: r.e.Name}}
	if r.e.MAC != "" {
		ids = append([]pluginsdk.Identifier{{Kind: "mac", Value: r.e.MAC}}, ids...)
	}
	model := r.e.Model
	if model == "" {
		model = "Apple TV"
	}
	return pluginsdk.Device{ExternalID: r.id(), Name: r.e.Name, Manufacturer: "Apple", Model: model, Identifiers: ids, Capabilities: caps}
}

func (r *runner) set(key string, avail pluginsdk.Availability, reason string, v any) {
	_ = r.out.StateWithReason(r.capID(key), avail, reason, v)
}

// report sends the device and, with the connection state, all capability states.
func (r *runner) report() {
	r.mu.Lock()
	d := r.device()
	r.mu.Unlock()
	if err := r.out.UpsertDevice(d); err != nil {
		r.out.Logf("warn", "reporting %s failed: %v", r.e.Name, err)
	}
}

func (r *runner) reportStatic() {
	r.set("address", pluginsdk.Available, "", map[string]any{"value": r.e.Host})
	r.set("model", pluginsdk.Available, "", map[string]any{"value": orDefault(r.e.Model, "Apple TV")})
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// markUnavailable reports every dynamic capability unreachable; the change is
// logged once.
func (r *runner) markUnavailable(why string) {
	r.mu.Lock()
	was := r.reachable
	f := false
	r.reachable = &f
	r.status = -1
	r.mu.Unlock()
	if was == nil || *was {
		r.out.Logf("warn", "%s (%s) is not reachable: %s", r.e.Name, r.e.Host, why)
	}
	reason := pluginsdk.ReasonNoResponse
	r.set("online", pluginsdk.Available, "", map[string]any{"on": false})
	r.set("player", pluginsdk.Unavailable, reason, nil)
	r.set("state", pluginsdk.Unavailable, reason, nil)
}

func (r *runner) markReachable() {
	r.mu.Lock()
	was := r.reachable
	t := true
	r.reachable = &t
	r.mu.Unlock()
	if was == nil || !*was {
		r.out.Logf("info", "%s (%s) is connected", r.e.Name, r.e.Host)
	}
	r.set("online", pluginsdk.Available, "", map[string]any{"on": true})
}

func statusName(s int) string {
	switch s {
	case statusAsleep:
		return "asleep"
	case statusScreensaver:
		return "screensaver"
	case statusAwake:
		return "awake"
	case statusIdle:
		return "idle"
	}
	return "unknown"
}

// reportStatus sends the player and display state for an attention state.
// Asleep and screensaver count as off (the display is dark or idle).
func (r *runner) reportStatus(s int) {
	r.mu.Lock()
	r.status = s
	last := r.lastApp
	r.mu.Unlock()
	r.set("state", pluginsdk.Available, "", map[string]any{"value": statusName(s)})
	if s == statusUnknown {
		r.set("player", pluginsdk.Unknown, "", nil)
		return
	}
	st := map[string]any{"on": s == statusAwake || s == statusIdle}
	if last != "" {
		st["source"] = last // the app launched last from HomeSphere
	}
	r.set("player", pluginsdk.Available, "", st)
}

// refreshApps loads the app list; a changed list is reported with the device.
func (r *runner) refreshApps(ctx context.Context, c *companion) {
	list, err := c.apps(ctx)
	if err != nil {
		return // keep the old list; the next round tries again
	}
	sort.Slice(list, func(i, j int) bool {
		a, b := strings.ToLower(list[i].Name), strings.ToLower(list[j].Name)
		if a != b {
			return a < b
		}
		return list[i].ID < list[j].ID
	})
	if len(list) > maxApps {
		list = list[:maxApps]
	}
	r.mu.Lock()
	same := len(list) == len(r.apps)
	for i := 0; same && i < len(list); i++ {
		same = list[i] == r.apps[i]
	}
	if !same {
		r.apps = list
	}
	r.mu.Unlock()
	if !same {
		r.report()
	}
}

// run connects and polls until ctx ends.
func (r *runner) run(ctx context.Context) {
	r.report()
	r.reportStatic()
	fails := 0
	var lastRelocate time.Time
	for ctx.Err() == nil {
		c, err := r.connect(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			fails++
			r.markUnavailable(describeError(err))
			if fails >= 3 && r.relocate != nil && time.Since(lastRelocate) >= relocateGap {
				lastRelocate = time.Now()
				if host, port, ok := r.relocate(ctx, r.e); ok && (host != r.e.Host || port != r.e.Port) {
					r.e.Host, r.e.Port = host, port
					if r.moved != nil {
						r.moved(r.e.ID, host, port)
					}
					r.report()
					r.reportStatic()
					fails = 0
					continue
				}
			}
			if !r.sleep(ctx, r.backoff(fails)) {
				return
			}
			continue
		}
		fails = 0
		r.serve(ctx, c)
		c.close()
		r.mu.Lock()
		r.conn = nil
		r.mu.Unlock()
		if ctx.Err() != nil {
			return
		}
		if !r.sleep(ctx, r.retry) {
			return
		}
	}
}

func (r *runner) backoff(fails int) time.Duration {
	d := r.retry
	for i := 1; i < fails && d < 12*r.retry; i++ {
		d *= 2
	}
	return min(d, 12*r.retry)
}

func (r *runner) sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func (r *runner) connect(ctx context.Context) (*companion, error) {
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	c, err := connectCompanion(ctx, r.dial, r.e.Host, r.e.Port, r.creds)
	if err != nil {
		return nil, err
	}
	if err := c.startSession(cctx, "HomeSphere", r.e.identity()); err != nil {
		c.close()
		return nil, err
	}
	return c, nil
}

// maxPollGap is the longest interval between attention state queries while
// the Apple TV does not answer them.
const maxPollGap = 60 * time.Second

// pollGap is the interval after fails unanswered queries in a row: the poll
// interval doubled per failure, at most maxPollGap (or the poll interval if
// that is longer).
func (r *runner) pollGap(fails int) time.Duration {
	d := r.poll
	for i := 0; i < fails && d < maxPollGap; i++ {
		d *= 2
	}
	return max(min(d, maxPollGap), r.poll)
}

// attentionFailed handles a query that failed while the connection stands:
// the player stays available (state events and the last known state carry
// it); without any state it shows Unknown. The switch is logged once.
func (r *runner) attentionFailed() {
	r.mu.Lock()
	first := !r.eventsOnly
	r.eventsOnly = true
	none := r.status < 0
	r.mu.Unlock()
	if first {
		r.out.Logf("info", "%s (%s): FetchAttentionState not answered, using status events", r.e.Name, r.e.Host)
	}
	if none {
		r.reportStatus(statusUnknown)
	}
}

func (r *runner) attentionAnswered() {
	r.mu.Lock()
	r.eventsOnly = false
	r.mu.Unlock()
}

// forwardEvents reports the states the Apple TV pushes until the connection or
// ctx ends.
func (r *runner) forwardEvents(ctx context.Context, c *companion) {
	for {
		select {
		case s := <-c.events:
			r.reportStatus(s)
		case <-c.done:
			return
		case <-ctx.Done():
			return
		}
	}
}

// serve polls over an established connection until it breaks. A query the
// Apple TV does not answer does not end it: newer tvOS versions push the
// state as events instead.
func (r *runner) serve(ctx context.Context, c *companion) {
	r.mu.Lock()
	r.conn = c
	r.mu.Unlock()
	r.markReachable()
	sctx, stop := context.WithCancel(ctx)
	defer stop()
	go r.forwardEvents(sctx, c)
	r.refreshApps(ctx, c)
	nextApps := time.Now().Add(appsEvery)
	fails := 0
	t := time.NewTimer(0)
	defer t.Stop()
	<-t.C
	for {
		pctx, cancel := context.WithTimeout(ctx, requestTimeout)
		s, err := c.attentionState(pctx)
		cancel()
		switch {
		case err == nil:
			fails = 0
			r.attentionAnswered()
			r.reportStatus(s)
		case ctx.Err() != nil:
			return
		case !c.alive() || errors.Is(err, errConnWrite):
			r.markUnavailable(describeError(err))
			return
		default:
			fails++
			r.attentionFailed()
		}
		if time.Now().After(nextApps) {
			r.refreshApps(ctx, c)
			nextApps = time.Now().Add(appsEvery)
		}
		t.Reset(r.pollGap(fails))
		select {
		case <-ctx.Done():
			return
		case <-c.done:
			r.markUnavailable("connection closed")
			return
		case <-t.C:
		case <-r.nudge:
			// Go 1.23+: Reset needs no drained channel; receiving from t.C
			// after a Stop that returned false would block forever.
		}
	}
}

// describeError is a log-safe one-line reason (errors carry no secrets).
func describeError(err error) string {
	s := err.Error()
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// refreshSoon asks the polling loop for an immediate and, after the Apple TV
// had time to react, a second state refresh.
func (r *runner) refreshSoon() {
	kick := func() {
		select {
		case r.nudge <- struct{}{}:
		default:
		}
	}
	kick()
	time.AfterFunc(2*time.Second, kick)
}

func (r *runner) current() (*companion, error) {
	r.mu.Lock()
	c := r.conn
	r.mu.Unlock()
	if c == nil || !c.alive() {
		return nil, pluginsdk.ErrUnavailable
	}
	return c, nil
}

// command executes a command of one capability of this Apple TV.
func (r *runner) command(ctx context.Context, key, name string, args map[string]any) error {
	c, err := r.current()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 3*requestTimeout)
	defer cancel()
	var cmdErr error
	switch key {
	case "player":
		switch name {
		case "turn_on":
			cmdErr = c.press(ctx, hidWake)
		case "turn_off":
			cmdErr = c.press(ctx, hidSleep)
		case "play", "pause":
			// The remote has one play/pause key; the Apple TV's playing state
			// is not known, so both commands press it.
			cmdErr = c.press(ctx, hidPlayPause)
		case "send_key":
			want, _ := args["key"].(string)
			hid := -1
			for _, k := range remoteKeys {
				if k.key == want {
					hid = k.hid
				}
			}
			if hid < 0 {
				return pluginsdk.Errorf("invalid_args", "unknown key")
			}
			cmdErr = c.press(ctx, hid)
		case "play_media":
			id, _ := args["id"].(string)
			if !r.knownApp(id) {
				return pluginsdk.Errorf("invalid_args", "unknown app")
			}
			if kind, _ := args["kind"].(string); kind != "" && kind != "app" {
				return pluginsdk.Errorf("invalid_args", "only apps can be started")
			}
			if cmdErr = c.launch(ctx, id); cmdErr == nil {
				r.mu.Lock()
				r.lastApp = id
				r.mu.Unlock()
				r.set("player", pluginsdk.Available, "", map[string]any{"on": true, "source": id})
			}
		default:
			return pluginsdk.Errorf("unsupported", "the Apple TV does not support %s", name)
		}
	default:
		return pluginsdk.Errorf("invalid_args", "unknown capability")
	}
	if cmdErr != nil {
		return pluginsdk.Errorf("send_failed", "the Apple TV did not accept the command: %v", cmdErr)
	}
	r.refreshSoon()
	return nil
}

func (r *runner) knownApp(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, a := range r.apps {
		if a.ID == id {
			return true
		}
	}
	return false
}
