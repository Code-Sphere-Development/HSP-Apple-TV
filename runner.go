package main

import (
	"context"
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

// buttons are the remote keys, in display order: capability key -> HID code.
var buttons = []struct {
	key string
	hid int
}{
	{"up", hidUp}, {"down", hidDown}, {"left", hidLeft}, {"right", hidRight}, {"ok", hidSelect},
	{"menu", hidMenu}, {"home", hidHome}, {"play_pause", hidPlayPause},
	{"volume_up", hidVolumeUp}, {"volume_down", hidVolumeDown},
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

	mu        sync.Mutex
	conn      *companion
	reachable *bool // nil until the first attempt
	apps      []app // sorted by name
	lastApp   string
	status    int
	nudge     chan struct{}
}

func newRunner(e deviceEntry, c credentials, out sink, locale string) *runner {
	return &runner{e: e, creds: c, out: out, locale: locale, dial: defaultDial, poll: defaultPollSeconds * time.Second,
		retry: 5 * time.Second, nudge: make(chan struct{}, 1), status: -1}
}

func (r *runner) id() string { return r.e.extID() }

func (r *runner) capID(key string) string { return r.id() + "/" + key }

func (r *runner) device() pluginsdk.Device {
	name := func(k string) string { return capName(r.locale, k) }
	caps := []pluginsdk.Capability{
		{ExternalID: r.capID("player"), Key: "player", Name: name("player"), Type: pluginsdk.TypeMediaPlayer, ConfirmsState: true},
		{ExternalID: r.capID("online"), Key: "online", Name: name("online"), Type: pluginsdk.TypeBinarySensor, DisplayHint: "connectivity"},
	}
	if len(r.apps) > 0 {
		opts := make([]string, 0, len(r.apps))
		labels := map[string]string{}
		for _, a := range r.apps {
			opts = append(opts, a.ID)
			labels[a.ID] = a.Name
		}
		caps = append(caps, pluginsdk.Capability{ExternalID: r.capID("app"), Key: "app", Name: name("app"), Type: pluginsdk.TypeSelect,
			ConfirmsState: true, Attributes: map[string]any{"options": opts, "value_labels": labels}})
	}
	for _, b := range buttons {
		caps = append(caps, pluginsdk.Capability{ExternalID: r.capID(b.key), Key: b.key, Name: name(b.key), Type: pluginsdk.TypeButton})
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
	r.set("app", pluginsdk.Unavailable, reason, nil)
	for _, b := range buttons {
		r.set(b.key, pluginsdk.Unavailable, reason, nil)
	}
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
	for _, b := range buttons {
		r.set(b.key, pluginsdk.Available, "", nil)
	}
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
	} else {
		r.set("player", pluginsdk.Available, "", map[string]any{"on": s == statusAwake || s == statusIdle})
	}
	if last != "" {
		r.set("app", pluginsdk.Available, "", map[string]any{"option": last})
	} else {
		r.set("app", pluginsdk.Unknown, "", nil)
	}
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
	if err := c.startSession(cctx, "HomeSphere"); err != nil {
		c.close()
		return nil, err
	}
	return c, nil
}

// serve polls over an established connection until it fails.
func (r *runner) serve(ctx context.Context, c *companion) {
	r.mu.Lock()
	r.conn = c
	r.mu.Unlock()
	r.markReachable()
	r.refreshApps(ctx, c)
	nextApps := time.Now().Add(appsEvery)
	t := time.NewTicker(r.poll)
	defer t.Stop()
	for {
		pctx, cancel := context.WithTimeout(ctx, requestTimeout)
		s, err := c.attentionState(pctx)
		cancel()
		if err != nil {
			if ctx.Err() == nil {
				r.markUnavailable(describeError(err))
			}
			return
		}
		r.reportStatus(s)
		if time.Now().After(nextApps) {
			r.refreshApps(ctx, c)
			nextApps = time.Now().Add(appsEvery)
		}
		select {
		case <-ctx.Done():
			return
		case <-c.done:
			r.markUnavailable("connection closed")
			return
		case <-t.C:
		case <-r.nudge:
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
		default:
			return pluginsdk.Errorf("unsupported", "the Apple TV does not support %s", name)
		}
	case "app":
		if name != "select_option" {
			return pluginsdk.Errorf("invalid_args", "capability takes only select_option")
		}
		opt, _ := args["option"].(string)
		if !r.knownApp(opt) {
			return pluginsdk.Errorf("invalid_args", "unknown app")
		}
		if cmdErr = c.launch(ctx, opt); cmdErr == nil {
			r.mu.Lock()
			r.lastApp = opt
			r.mu.Unlock()
			r.set("app", pluginsdk.Available, "", map[string]any{"option": opt})
		}
	default:
		hid := -1
		for _, b := range buttons {
			if b.key == key {
				hid = b.hid
			}
		}
		if hid < 0 {
			return pluginsdk.Errorf("invalid_args", "unknown capability")
		}
		if name != "press" {
			return pluginsdk.Errorf("invalid_args", "capability takes only the command press")
		}
		cmdErr = c.press(ctx, hid)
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
