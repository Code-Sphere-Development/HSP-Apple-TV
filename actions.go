package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Code-Sphere-Development/HomeSphere/sdk/go/pluginsdk"
)

const (
	pairTimeout = 3 * time.Minute
	maxPairs    = 4
)

// pairSession is a pair-setup waiting for the PIN.
type pairSession struct {
	p                *pairing
	host             string
	port             int
	name, model, mac string
	timer            *time.Timer
}

func errCode(code, msg string) error { return pluginsdk.Errorf(code, "%s", msg) }
func errArgs(msg string) error       { return errCode("invalid_args", msg) }

func decodeStrict(raw json.RawMessage, v any) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		raw = []byte("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return errArgs("the request is not valid")
	}
	return nil
}

// Action implements the actions of the UI pages (all admin-only, see
// plugin.yaml): status, list, discover, pair_start, pair_finish,
// pair_cancel, remove.
func (h *handler) Action(ctx context.Context, action string, payload json.RawMessage) (json.RawMessage, error) {
	var (
		res any
		err error
	)
	switch action {
	case "status":
		res = h.actionStatus()
	case "list":
		res = h.actionList()
	case "discover":
		res, err = h.actionDiscover(ctx)
	case "pair_start":
		res, err = h.actionPairStart(ctx, payload)
	case "pair_finish":
		res, err = h.actionPairFinish(payload)
	case "pair_cancel":
		res, err = h.actionPairCancel(payload)
	case "remove":
		res, err = h.actionRemove(payload)
	default:
		return nil, pluginsdk.Errorf("unknown_action", "unknown action %q", action)
	}
	if err != nil {
		return nil, err
	}
	return json.Marshal(res)
}

func (h *handler) actionStatus() any {
	h.mu.Lock()
	defer h.mu.Unlock()
	return map[string]any{"devices": len(h.entries), "pairing": len(h.pairs)}
}

type listedDevice struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Host   string `json:"host"`
	Port   int    `json:"port"`
	Model  string `json:"model"`
	Online *bool  `json:"online"` // null: not connected yet
}

// actionList lists the paired Apple TVs sorted by name. It never contains
// keys.
func (h *handler) actionList() any {
	h.mu.Lock()
	defer h.mu.Unlock()
	list := make([]listedDevice, 0, len(h.entries))
	for _, e := range h.entries {
		d := listedDevice{ID: e.ID, Name: e.Name, Host: e.Host, Port: e.Port, Model: e.Model}
		if s := h.slots[e.ID]; s != nil {
			s.r.mu.Lock()
			d.Online = s.r.reachable
			s.r.mu.Unlock()
		}
		list = append(list, d)
	}
	sort.Slice(list, func(i, j int) bool {
		a, b := strings.ToLower(list[i].Name), strings.ToLower(list[j].Name)
		if a != b {
			return a < b
		}
		return list[i].ID < list[j].ID
	})
	return map[string]any{"devices": list}
}

type discovered struct {
	Name   string `json:"name"`
	Host   string `json:"host"`
	Port   int    `json:"port"`
	Model  string `json:"model"`
	MAC    string `json:"mac"`
	Paired bool   `json:"paired"`
}

func (h *handler) actionDiscover(ctx context.Context) (any, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	found, err := discoverApple(ctx, h.mdnsConfig())
	if err != nil {
		return nil, errCode("discover_failed", "the network search failed")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]discovered, 0, len(found))
	for _, f := range found {
		d := discovered{Name: f.Name, Host: f.Host, Port: f.Port, Model: f.Model, MAC: f.MAC}
		for _, e := range h.entries {
			if (f.MAC != "" && e.MAC == f.MAC) || e.Host == f.Host {
				d.Paired = true
			}
		}
		out = append(out, d)
	}
	return map[string]any{"devices": out}, nil // already sorted by name
}

var pinPattern = regexp.MustCompile(`^[0-9]{4}$`)

func (h *handler) actionPairStart(ctx context.Context, payload json.RawMessage) (any, error) {
	var in struct {
		Host  string `json:"host"`
		Port  int    `json:"port"`
		Name  string `json:"name"`
		Model string `json:"model"`
		MAC   string `json:"mac"`
	}
	if err := decodeStrict(payload, &in); err != nil {
		return nil, err
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(in.Host))
	if err != nil || !ip.Is4() || !h.allowed(ip) {
		return nil, errCode("invalid_host", "the address is not a local IPv4 address")
	}
	if in.Port < 0 || in.Port > 65535 {
		return nil, errArgs("the port is not valid")
	}
	if in.Name != "" && !validName(in.Name) {
		return nil, errArgs("the name is not valid")
	}
	if len(in.Model) > 64 || len(in.MAC) > 32 {
		return nil, errArgs("the request is not valid")
	}
	host := ip.String()
	if in.Port == 0 { // manual entry: the Companion port comes from mDNS
		sctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		found, _ := discoverApple(sctx, h.mdnsConfig())
		cancel()
		for _, f := range found {
			if f.Host == host {
				in.Port, in.Name, in.Model, in.MAC = f.Port, orDefault(in.Name, f.Name), f.Model, f.MAC
			}
		}
		if in.Port == 0 {
			return nil, errCode("not_found", "no Apple TV answered at this address")
		}
	}
	h.mu.Lock()
	h.expireLocked()
	if len(h.pairs) >= maxPairs {
		h.mu.Unlock()
		return nil, errCode("busy", "too many pairings are running")
	}
	h.mu.Unlock()
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	p, err := startPairing(cctx, h.dialer(), host, in.Port)
	if err != nil {
		return nil, pairErrorCode(err)
	}
	id, err := randomID()
	if err != nil {
		p.close()
		return nil, errCode("pair_failed", "pairing could not be started")
	}
	s := &pairSession{p: p, host: host, port: in.Port, name: in.Name, model: in.Model, mac: strings.ToLower(in.MAC)}
	h.mu.Lock()
	h.pairs[id] = s
	s.timer = time.AfterFunc(pairTimeout, func() { h.dropPair(id) })
	h.mu.Unlock()
	return map[string]any{"session": id, "name": in.Name}, nil
}

func randomID() (string, error) {
	b := make([]byte, 12)
	if _, err := randReader.Read(b); err != nil {
		return "", err
	}
	const hexd = "0123456789abcdef"
	out := make([]byte, 24)
	for i, v := range b {
		out[2*i], out[2*i+1] = hexd[v>>4], hexd[v&15]
	}
	return string(out), nil
}

func (h *handler) dropPair(id string) {
	h.mu.Lock()
	s := h.pairs[id]
	delete(h.pairs, id)
	h.mu.Unlock()
	if s != nil {
		s.timer.Stop()
		s.p.close()
	}
}

func (h *handler) expireLocked() {
	for id, s := range h.pairs {
		if time.Since(s.p.started) > pairTimeout {
			s.timer.Stop()
			s.p.close()
			delete(h.pairs, id)
		}
	}
}

// pairErrorCode turns what went wrong into a plugin error code the page
// translates.
func pairErrorCode(err error) error {
	var pe *pairError
	if errors.As(err, &pe) {
		switch pe.code {
		case hapErrAuthentication:
			return errCode("wrong_pin", "the PIN is wrong")
		case hapErrMaxTries, hapErrBackoff:
			return errCode("too_many_tries", "too many attempts, try again later")
		case hapErrBusy, hapErrUnavailable:
			return errCode("busy", "the Apple TV is busy")
		}
		return errCode("pair_failed", "pairing failed")
	}
	var ne net.Error
	if errors.As(err, &ne) || errors.Is(err, context.DeadlineExceeded) {
		return errCode("unreachable", "the Apple TV is not reachable")
	}
	return errCode("pair_failed", "pairing failed")
}

func (h *handler) actionPairFinish(payload json.RawMessage) (any, error) {
	var in struct {
		Session string `json:"session"`
		PIN     string `json:"pin"`
		Name    string `json:"name"`
	}
	if err := decodeStrict(payload, &in); err != nil {
		return nil, err
	}
	if !pinPattern.MatchString(in.PIN) {
		return nil, errCode("invalid_pin", "the PIN has four digits")
	}
	if in.Name != "" && !validName(in.Name) {
		return nil, errArgs("the name is not valid")
	}
	h.mu.Lock()
	s := h.pairs[in.Session]
	delete(h.pairs, in.Session) // the Apple TV accepts one attempt per pairing
	h.mu.Unlock()
	if s == nil {
		return nil, errCode("session_expired", "the pairing has expired, start again")
	}
	s.timer.Stop()
	creds, err := s.p.finish(in.PIN)
	if err != nil {
		return nil, pairErrorCode(err)
	}
	name := orDefault(strings.TrimSpace(in.Name), orDefault(s.name, "Apple TV"))
	e := entryFor(name, s.host, s.port, s.model, s.mac, creds)
	if err := e.valid(); err != nil {
		return nil, errCode("pair_failed", "the Apple TV sent unusable data")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	next := make([]deviceEntry, 0, len(h.entries)+1)
	for _, old := range h.entries {
		if old.ID != e.ID {
			next = append(next, old)
		}
	}
	if len(next) >= maxEntries {
		return nil, errCode("too_many", "too many Apple TVs")
	}
	next = append(next, e)
	sortEntries(next)
	if err := (store{h.dataDir}).save(next); err != nil {
		h.out.Logf("warn", "saving the paired Apple TV failed: %v", err)
		return nil, errCode("store_failed", "the pairing could not be saved")
	}
	h.entries = next
	if old := h.slots[e.ID]; old != nil { // paired again: the new keys replace the old
		old.stop()
		delete(h.slots, e.ID)
	}
	h.reconcileLocked()
	return map[string]any{"id": e.ID, "name": e.Name, "host": e.Host}, nil
}

func (h *handler) actionPairCancel(payload json.RawMessage) (any, error) {
	var in struct {
		Session string `json:"session"`
	}
	if err := decodeStrict(payload, &in); err != nil {
		return nil, err
	}
	h.dropPair(in.Session)
	return map[string]any{}, nil
}

func (h *handler) actionRemove(payload json.RawMessage) (any, error) {
	var in struct {
		ID string `json:"id"`
	}
	if err := decodeStrict(payload, &in); err != nil {
		return nil, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	next := make([]deviceEntry, 0, len(h.entries))
	found := false
	for _, e := range h.entries {
		if e.ID == in.ID {
			found = true
			continue
		}
		next = append(next, e)
	}
	if !found {
		return nil, errCode("not_found", "this Apple TV is not paired")
	}
	if err := (store{h.dataDir}).save(next); err != nil {
		return nil, errCode("store_failed", "the change could not be saved")
	}
	h.entries = next
	h.reconcileLocked()
	return map[string]any{}, nil
}
