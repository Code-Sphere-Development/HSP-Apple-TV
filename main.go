// Command plugin-appletv controls Apple TVs over the local network with the
// Companion protocol (see plugin/plugin.yaml). It does not use any cloud.
package main

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/Code-Sphere-Development/HomeSphere/sdk/go/pluginsdk"
)

// slot is a running Apple TV.
type slot struct {
	r    *runner
	e    deviceEntry
	poll int
	stop context.CancelFunc
}

type handler struct {
	mu      sync.Mutex
	out     sink
	ctx     context.Context
	locale  string // system language from Welcome ("" means German)
	cfg     config
	dataDir string // data directory, "" without storage
	entries []deviceEntry
	slots   map[string]*slot // by pairing identifier
	pairs   map[string]*pairSession

	// Seams (zero values select the real ones).
	dial      dialFunc
	mdns      *mdnsConfig
	allowHost func(netip.Addr) bool // addresses an Apple TV may have
	retry     time.Duration         // reconnect delay
	poll      time.Duration         // poll interval instead of the configured one
	manual    bool                  // no runner goroutines: tests drive them
}

func main() { pluginsdk.Run("appletv", &handler{}) }

func (h *handler) Start(ctx context.Context, c *pluginsdk.Client, raw json.RawMessage) error {
	h.mu.Lock()
	h.locale = c.Locale()
	if h.dataDir == "" {
		h.dataDir = os.Getenv(pluginsdk.EnvData)
	}
	h.mu.Unlock()
	return h.start(ctx, c, raw)
}

// start returns at once; the connections are made in the background so the
// plugin is Ready even while the Apple TVs are unreachable.
func (h *handler) start(ctx context.Context, out sink, raw json.RawMessage) error {
	h.mu.Lock()
	h.out, h.ctx = out, ctx
	h.slots = map[string]*slot{}
	h.pairs = map[string]*pairSession{}
	h.mu.Unlock()
	entries, err := store{h.dataDir}.load()
	if err != nil {
		out.Logf("warn", "Apple TV plugin: the paired Apple TVs cannot be read: %v", err)
	}
	cfg, cerr := parseConfig(raw)
	if cerr != nil {
		out.Logf("warn", "Apple TV plugin configuration invalid: %v", cerr)
		cfg = config{PollSeconds: defaultPollSeconds}
	}
	h.mu.Lock()
	h.entries, h.cfg = entries, cfg
	h.reconcileLocked()
	h.mu.Unlock()
	go func() { // forget unfinished pairings when the plugin ends
		<-ctx.Done()
		h.mu.Lock()
		for id, s := range h.pairs {
			s.p.close()
			delete(h.pairs, id)
		}
		h.mu.Unlock()
	}()
	return nil
}

// ConfigChanged applies a new configuration live; an invalid one is rejected.
func (h *handler) ConfigChanged(_ context.Context, raw json.RawMessage) error {
	cfg, err := parseConfig(raw)
	if err != nil {
		return err
	}
	h.mu.Lock()
	h.cfg = cfg
	h.reconcileLocked()
	h.mu.Unlock()
	return nil
}

func (h *handler) dialer() dialFunc {
	if h.dial != nil {
		return h.dial
	}
	return defaultDial
}

func (h *handler) mdnsConfig() mdnsConfig {
	if h.mdns != nil {
		return *h.mdns
	}
	return defaultMDNS()
}

func (h *handler) allowed(a netip.Addr) bool {
	if h.allowHost != nil {
		return h.allowHost(a)
	}
	return privateAddr(a)
}

// reconcileLocked starts, restarts and stops the runners to match the paired
// Apple TVs and removes devices that are gone. h.mu is held.
func (h *handler) reconcileLocked() {
	want := map[string]deviceEntry{}
	for _, e := range h.entries {
		want[e.ID] = e
	}
	for id, s := range h.slots {
		e, ok := want[id]
		if ok && e == s.e && s.poll == h.cfg.PollSeconds {
			continue
		}
		s.stop()
		delete(h.slots, id)
		if !ok {
			if err := h.out.RemoveDevice(s.r.id()); err != nil {
				h.out.Logf("warn", "removing %s failed: %v", s.e.Name, err)
			}
		}
	}
	for _, e := range h.entries {
		if h.slots[e.ID] != nil {
			continue
		}
		c, err := e.creds()
		if err != nil {
			h.out.Logf("warn", "skipped a stored Apple TV: %v", err)
			continue
		}
		r := newRunner(e, c, h.out, h.locale)
		r.dial = h.dialer()
		r.poll = h.cfg.pollEvery()
		if h.poll > 0 {
			r.poll = h.poll
		}
		if h.retry > 0 {
			r.retry = h.retry
		}
		r.relocate = h.relocate
		r.moved = h.moved
		ctx, cancel := context.WithCancel(h.ctx)
		h.slots[e.ID] = &slot{r: r, e: e, poll: h.cfg.PollSeconds, stop: cancel}
		if !h.manual {
			go r.run(ctx)
		}
	}
}

// relocate finds an Apple TV whose address changed, by AirPlay device ID or
// name.
func (h *handler) relocate(ctx context.Context, e deviceEntry) (string, int, bool) {
	found, err := discoverApple(ctx, h.mdnsConfig())
	if err != nil {
		return "", 0, false
	}
	for _, f := range found {
		if (e.MAC != "" && f.MAC == e.MAC) || (e.MAC == "" && f.Name == e.Name) {
			return f.Host, f.Port, true
		}
	}
	return "", 0, false
}

// moved stores the new address of an Apple TV.
func (h *handler) moved(id, host string, port int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i := range h.entries {
		if h.entries[i].ID == id {
			h.entries[i].Host, h.entries[i].Port = host, port
			if s := h.slots[id]; s != nil {
				s.e = h.entries[i] // the runner already uses it: no restart
			}
		}
	}
	if err := (store{h.dataDir}).save(h.entries); err != nil {
		h.out.Logf("warn", "saving the new address failed: %v", err)
	}
}

// Command routes a command to the runner owning the capability.
func (h *handler) Command(ctx context.Context, extCapID, name string, args map[string]any) error {
	h.mu.Lock()
	var r *runner
	var key string
	for _, s := range h.slots {
		if p := s.r.id() + "/"; len(extCapID) > len(p) && extCapID[:len(p)] == p {
			r, key = s.r, extCapID[len(p):]
			break
		}
	}
	h.mu.Unlock()
	if r == nil {
		return pluginsdk.Errorf("invalid_args", "unknown capability")
	}
	return r.command(ctx, key, name, args)
}

func (h *handler) Snapshot(context.Context, string) ([]byte, string, error) {
	return nil, "", pluginsdk.Errorf("unsupported", "the Apple TV plugin has no snapshots")
}
