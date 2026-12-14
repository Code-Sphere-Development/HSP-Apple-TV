package main

import (
	"context"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

// The Companion protocol is what the Apple TV remote app speaks (TCP, the
// port is announced with mDNS _companion-link._tcp). A frame is one byte
// frame type, a three byte big-endian length and the payload; after
// pair-verify E_OPACK payloads are ChaCha20-Poly1305 encrypted (the frame
// header is the associated data, the nonce a little-endian counter) and carry
// OPACK dictionaries: requests {_i: name, _x: id, _t: 2, _c: content} and
// responses with the same _x and _t 3.

type frameType byte

const (
	ftNoOp    frameType = 1
	ftPSStart frameType = 3
	ftPSNext  frameType = 4
	ftPVStart frameType = 5
	ftPVNext  frameType = 6
	ftEOPACK  frameType = 8
)

const (
	maxFrame       = 1 << 20
	dialTimeout    = 5 * time.Second
	ioTimeout      = 10 * time.Second
	requestTimeout = 8 * time.Second
)

// Message types of the _t field.
const (
	msgEvent    = 1
	msgRequest  = 2
	msgResponse = 3
)

type dialFunc func(ctx context.Context, host string, port int) (net.Conn, error)

func defaultDial(ctx context.Context, host string, port int) (net.Conn, error) {
	d := net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
	return d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
}

// frameConn reads and writes frames, encrypting after setKeys.
type frameConn struct {
	c         net.Conn
	wmu       sync.Mutex
	out, in   cipher.AEAD
	outN, inN uint64
}

func nonceFor(n uint64) []byte {
	b := make([]byte, 12)
	binary.LittleEndian.PutUint64(b, n)
	return b
}

func (f *frameConn) setKeys(outKey, inKey []byte) error {
	o, err := newAEAD(outKey)
	if err != nil {
		return err
	}
	i, err := newAEAD(inKey)
	if err != nil {
		return err
	}
	f.wmu.Lock()
	f.out, f.outN = o, 0
	f.wmu.Unlock()
	f.in, f.inN = i, 0
	return nil
}

func (f *frameConn) write(t frameType, payload []byte) error {
	f.wmu.Lock()
	defer f.wmu.Unlock()
	n := len(payload)
	if f.out != nil {
		n += f.out.Overhead()
	}
	if n > maxFrame {
		return errors.New("frame too large")
	}
	hdr := []byte{byte(t), byte(n >> 16), byte(n >> 8), byte(n)}
	body := payload
	if f.out != nil {
		body = f.out.Seal(nil, nonceFor(f.outN), payload, hdr)
		f.outN++
	}
	_ = f.c.SetWriteDeadline(time.Now().Add(ioTimeout))
	_, err := f.c.Write(append(hdr, body...))
	return err
}

// read returns the next frame; only one goroutine may read.
func (f *frameConn) read() (frameType, []byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(f.c, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
	if n > maxFrame {
		return 0, nil, errors.New("frame too large")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(f.c, body); err != nil {
		return 0, nil, err
	}
	if f.in != nil && frameType(hdr[0]) != ftNoOp {
		plain, err := f.in.Open(nil, nonceFor(f.inN), body, hdr[:])
		if err != nil {
			return 0, nil, errors.New("a frame could not be decrypted")
		}
		f.inN++
		body = plain
	}
	return frameType(hdr[0]), body, nil
}

// pairingExchange sends an OPACK payload {_pd: tlv, ...extra} and returns
// the answer's _pd. It runs before the reader goroutine starts.
func (f *frameConn) pairingExchange(t frameType, tlv []byte, extra map[string]any) ([]byte, error) {
	msg := map[string]any{"_pd": tlv}
	for k, v := range extra {
		msg[k] = v
	}
	raw, err := opackEncode(msg)
	if err != nil {
		return nil, err
	}
	_ = f.c.SetDeadline(time.Now().Add(ioTimeout))
	if err := f.write(t, raw); err != nil {
		return nil, err
	}
	for {
		_, body, err := f.read()
		if err != nil {
			return nil, err
		}
		v, err := opackDecode(body)
		if err != nil {
			continue // a NoOp or something we do not understand
		}
		m, ok := v.(map[string]any)
		if !ok {
			continue
		}
		if pd, ok := m["_pd"].([]byte); ok {
			return pd, nil
		}
		if _, ok := m["_em"]; ok {
			return nil, errors.New("the Apple TV refused the pairing message")
		}
	}
}

// pairing is a running pair-setup: connected, M1 sent, waiting for the PIN.
type pairing struct {
	fc      *frameConn
	setup   *pairSetup
	started time.Time
	m2      []byte
}

// startPairing connects and sends M1; the Apple TV shows a PIN.
func startPairing(ctx context.Context, dial dialFunc, host string, port int) (*pairing, error) {
	conn, err := dial(ctx, host, port)
	if err != nil {
		return nil, err
	}
	setup, err := newPairSetup(randReader)
	if err != nil {
		conn.Close()
		return nil, err
	}
	p := &pairing{fc: &frameConn{c: conn}, setup: setup, started: time.Now()}
	m2, err := p.fc.pairingExchange(ftPSStart, setup.m1(), map[string]any{"_pwTy": 1})
	if err != nil {
		conn.Close()
		return nil, err
	}
	p.m2 = m2
	return p, nil
}

// finish completes pairing with the PIN and closes the connection. The
// PIN is not kept.
func (p *pairing) finish(pin string) (credentials, error) {
	defer p.close()
	m3, err := p.setup.m3(p.m2, pin)
	if err != nil {
		return credentials{}, err
	}
	m4, err := p.fc.pairingExchange(ftPSNext, m3, nil)
	if err != nil {
		return credentials{}, err
	}
	m5, err := p.setup.m5(m4)
	if err != nil {
		return credentials{}, err
	}
	m6, err := p.fc.pairingExchange(ftPSNext, m5, nil)
	if err != nil {
		return credentials{}, err
	}
	return p.setup.finish(m6)
}

func (p *pairing) close() { _ = p.fc.c.Close() }

// companion is an authenticated, encrypted Companion session.
type companion struct {
	fc      *frameConn
	mu      sync.Mutex
	pending map[int64]chan map[string]any
	xid     int64
	done    chan struct{}
	err     error
	// events carries attention states pushed by the Apple TV; the reader
	// never blocks on it (a full channel drops the oldest state).
	events chan int
}

// connectCompanion connects, runs pair-verify and the session handshake and
// starts the reader. The connection is closed when ctx ends.
func connectCompanion(ctx context.Context, dial dialFunc, host string, port int, creds credentials) (*companion, error) {
	conn, err := dial(ctx, host, port)
	if err != nil {
		return nil, err
	}
	fc := &frameConn{c: conn}
	ex := func(first bool, tlv []byte) ([]byte, error) {
		if first {
			return fc.pairingExchange(ftPVStart, tlv, map[string]any{"_auTy": 4})
		}
		return fc.pairingExchange(ftPVNext, tlv, nil)
	}
	out, in, err := pairVerify(ex, creds, randReader)
	if err == nil {
		err = fc.setKeys(out, in)
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	c := &companion{fc: fc, pending: map[int64]chan map[string]any{}, xid: 1000 + int64(time.Now().UnixNano()%1000), done: make(chan struct{}), events: make(chan int, 4)}
	go c.readLoop()
	go func() {
		select {
		case <-ctx.Done():
			c.close()
		case <-c.done:
		}
	}()
	return c, nil
}

func (c *companion) readLoop() {
	var err error
	for {
		var t frameType
		var body []byte
		if t, body, err = c.fc.read(); err != nil {
			break
		}
		if t != ftEOPACK {
			continue
		}
		v, derr := opackDecode(body)
		m, ok := v.(map[string]any)
		if derr != nil || !ok {
			continue
		}
		if mt, _ := m["_t"].(int64); mt != msgResponse {
			if mt == msgEvent {
				c.handleEvent(m)
			}
			continue
		}
		x, _ := m["_x"].(int64)
		c.mu.Lock()
		ch := c.pending[x]
		delete(c.pending, x)
		c.mu.Unlock()
		if ch != nil {
			ch <- m
		}
	}
	c.mu.Lock()
	c.err = err
	c.mu.Unlock()
	close(c.done)
	_ = c.fc.c.Close()
}

// handleEvent passes the state of a SystemStatus/TVSystemStatus event on to
// c.events; everything else, and malformed content, is ignored.
func (c *companion) handleEvent(m map[string]any) {
	if name, _ := m["_i"].(string); name != "SystemStatus" && name != "TVSystemStatus" {
		return
	}
	content, _ := m["_c"].(map[string]any)
	s, ok := content["state"].(int64)
	if !ok || s < statusAsleep || s > statusIdle {
		return
	}
	for {
		select {
		case c.events <- int(s):
			return
		default:
			select {
			case <-c.events: // full: drop the oldest
			default:
			}
		}
	}
}

func (c *companion) close() { _ = c.fc.c.Close() }

// alive reports whether the reader still runs.
func (c *companion) alive() bool {
	select {
	case <-c.done:
		return false
	default:
		return true
	}
}

// errRequest is an error response of the Apple TV.
type errRequest struct{ msg string }

func (e *errRequest) Error() string { return "the Apple TV rejected the request: " + e.msg }

// errConnWrite marks a request that could not be written: the connection is
// broken (unlike a request the Apple TV simply does not answer).
var errConnWrite = errors.New("connection write failed")

// event sends one event (_t 1): no _x, no answer expected.
func (c *companion) event(name string, content map[string]any) error {
	raw, err := opackEncode(map[string]any{"_i": name, "_t": msgEvent, "_c": content})
	if err != nil {
		return err
	}
	if err := c.fc.write(ftEOPACK, raw); err != nil {
		return fmt.Errorf("%w: %v", errConnWrite, err)
	}
	return nil
}

// request sends one request and returns the response's _c content.
func (c *companion) request(ctx context.Context, name string, content map[string]any) (map[string]any, error) {
	if content == nil {
		content = map[string]any{}
	}
	c.mu.Lock()
	c.xid++
	x := c.xid
	ch := make(chan map[string]any, 1)
	c.pending[x] = ch
	c.mu.Unlock()
	drop := func() {
		c.mu.Lock()
		delete(c.pending, x)
		c.mu.Unlock()
	}
	raw, err := opackEncode(map[string]any{"_i": name, "_x": x, "_t": msgRequest, "_c": content})
	if err != nil {
		drop()
		return nil, err
	}
	if err := c.fc.write(ftEOPACK, raw); err != nil {
		drop()
		return nil, fmt.Errorf("%w: %v", errConnWrite, err)
	}
	timer := time.NewTimer(requestTimeout)
	defer timer.Stop()
	select {
	case m := <-ch:
		if em, ok := m["_em"].(string); ok {
			return nil, &errRequest{em}
		}
		res, _ := m["_c"].(map[string]any)
		return res, nil
	case <-c.done:
		return nil, errors.New("connection closed")
	case <-ctx.Done():
		drop()
		return nil, ctx.Err()
	case <-timer.C:
		drop()
		return nil, fmt.Errorf("no answer to %s", name)
	}
}

// HID codes of the remote's buttons (_hidC).
const (
	hidUp         = 1
	hidDown       = 2
	hidLeft       = 3
	hidRight      = 4
	hidMenu       = 5
	hidSelect     = 6
	hidHome       = 7
	hidVolumeUp   = 8
	hidVolumeDown = 9
	hidSleep      = 12
	hidWake       = 13
	hidPlayPause  = 14
)

// startSession registers the plugin as a remote, in the order pyatv uses:
// _systemInfo is required; _touchStart, _sessionStart and TVRCSessionStart
// are best effort (tvOS answers FetchAttentionState only for a session with a
// TV remote client, and newer versions push the state as events instead).
// The state events are subscribed with an _interest event.
func (c *companion) startSession(ctx context.Context, name string, id identity) error {
	if _, err := c.request(ctx, "_systemInfo", map[string]any{
		"_bf": 0, "_cf": 512, "_clFl": 128, "_i": id.DeviceID, "_idsID": id.IdsID,
		"_pubID": id.PubID, "_sf": 256, "_sv": "170.18", "model": "iPhone10,6", "name": name,
	}); err != nil {
		return err
	}
	_, _ = c.request(ctx, "_touchStart", map[string]any{"_height": 1000.0, "_tFl": 0, "_width": 1000.0})
	var sid [4]byte
	_, _ = randReader.Read(sid[:])
	_, _ = c.request(ctx, "_sessionStart", map[string]any{"_srvT": "com.apple.tvremoteservices", "_sid": int64(binary.BigEndian.Uint32(sid[:]))})
	_, _ = c.request(ctx, "TVRCSessionStart", map[string]any{"ProtocolVersionKey": "1.2"})
	return c.event("_interest", map[string]any{"_regEvents": []any{"_iMC", "SystemStatus", "TVSystemStatus"}})
}

// press taps a remote button: button down, then up.
func (c *companion) press(ctx context.Context, code int) error {
	if _, err := c.request(ctx, "_hidC", map[string]any{"_hBtS": 1, "_hidC": code}); err != nil {
		return err
	}
	select {
	case <-time.After(50 * time.Millisecond):
	case <-ctx.Done():
		return ctx.Err()
	}
	_, err := c.request(ctx, "_hidC", map[string]any{"_hBtS": 2, "_hidC": code})
	return err
}

// System status values of FetchAttentionState.
const (
	statusUnknown     = 0
	statusAsleep      = 1
	statusScreensaver = 2
	statusAwake       = 3
	statusIdle        = 4
)

func (c *companion) attentionState(ctx context.Context) (int, error) {
	res, err := c.request(ctx, "FetchAttentionState", nil)
	if err != nil {
		return 0, err
	}
	s, ok := res["state"].(int64)
	if !ok {
		return 0, errors.New("the attention state is missing")
	}
	return int(s), nil
}

// app is a launchable app: bundle identifier and display name.
type app struct{ ID, Name string }

func (c *companion) apps(ctx context.Context) ([]app, error) {
	res, err := c.request(ctx, "FetchLaunchableApplicationsEvent", nil)
	if err != nil {
		return nil, err
	}
	var out []app
	for id, v := range res {
		if name, ok := v.(string); ok && validBundleID(id) {
			out = append(out, app{id, name})
		}
	}
	return out, nil
}

func (c *companion) launch(ctx context.Context, bundleID string) error {
	_, err := c.request(ctx, "_launchApp", map[string]any{"_bundleID": bundleID})
	return err
}

func validBundleID(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}
