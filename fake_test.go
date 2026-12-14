package main

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Code-Sphere-Development/HomeSphere/sdk/go/pluginsdk"
)

// fakeATV is an Apple TV (accessory side of pair-setup, pair-verify and the
// Companion commands the plugin uses) on a loopback listener.
type fakeATV struct {
	t   *testing.T
	ln  net.Listener
	pin string
	id  string // pairing identifier
	key ed25519.PrivateKey

	mu         sync.Mutex
	paired     map[string][]byte // client id -> LTPK
	attention  int64
	apps       map[string]string
	hid        []string // "code:down" / "code:up"
	launched   []string
	requests   []string
	verifies   int
	setups     int
	conns      []net.Conn
	rejectName string // request name answered with an error

	noAttention bool             // FetchAttentionState is never answered
	sysInfo     map[string]any   // content of the last _systemInfo
	events      []map[string]any // events received from the plugin
	sessions    []*frameConn     // authenticated connections
}

// push sends an event to every authenticated connection.
func (f *fakeATV) push(name string, content any) {
	raw, _ := opackEncode(map[string]any{"_i": name, "_t": msgEvent, "_c": content})
	f.mu.Lock()
	list := append([]*frameConn(nil), f.sessions...)
	f.mu.Unlock()
	for _, fc := range list {
		_ = fc.write(ftEOPACK, raw)
	}
}

func (f *fakeATV) eventLog() []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]map[string]any(nil), f.events...)
}

func (f *fakeATV) requestLog() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.requests...)
}

func newFakeATV(t *testing.T, pin string) *fakeATV {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	f := &fakeATV{t: t, ln: ln, pin: pin, id: "AB12CD34-0000-4000-8000-00AABBCCDDEE", key: key,
		paired: map[string][]byte{}, attention: statusAwake,
		apps: map[string]string{"com.apple.TVWatchList": "TV", "com.netflix.Netflix": "Netflix", "com.apple.TVMusic": "Musik"}}
	go f.serve()
	t.Cleanup(f.close)
	return f
}

func (f *fakeATV) port() int { return f.ln.Addr().(*net.TCPAddr).Port }

func (f *fakeATV) close() {
	f.ln.Close()
	f.dropConns()
}

// dropConns closes all client connections (the Apple TV went away).
func (f *fakeATV) dropConns() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.conns {
		c.Close()
	}
	f.conns = nil
}

func (f *fakeATV) serve() {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		f.mu.Lock()
		f.conns = append(f.conns, c)
		f.mu.Unlock()
		go f.handle(&frameConn{c: c})
	}
}

func (f *fakeATV) pd(body []byte) (map[byte][]byte, bool) {
	v, err := opackDecode(body)
	if err != nil {
		return nil, false
	}
	m, _ := v.(map[string]any)
	raw, _ := m["_pd"].([]byte)
	t, err := decodeTLV8(raw)
	return t, err == nil
}

func (f *fakeATV) reply(fc *frameConn, t frameType, items ...tlvItem) error {
	raw, _ := opackEncode(map[string]any{"_pd": encodeTLV8(items...)})
	return fc.write(t, raw)
}

func (f *fakeATV) handle(fc *frameConn) {
	defer fc.c.Close()
	var srvB, srvSalt []byte
	var v, b, bigB *big.Int
	var key []byte
	var clientPub, accPub []byte
	var shared []byte
	for {
		t, body, err := fc.read()
		if err != nil {
			return
		}
		switch t {
		case ftPSStart:
			f.mu.Lock()
			f.setups++
			f.mu.Unlock()
			if _, ok := f.pd(body); !ok {
				return
			}
			srvSalt = make([]byte, 16)
			rand.Read(srvSalt)
			x := new(big.Int).SetBytes(srpHash(srvSalt, srpHash([]byte(srpUser+":"+f.pin))))
			v = new(big.Int).Exp(srpG, x, srpN)
			bb := make([]byte, 32)
			rand.Read(bb)
			b = new(big.Int).SetBytes(bb)
			k := new(big.Int).SetBytes(srpHash(srpN.Bytes(), srpPad(srpG)))
			bigB = new(big.Int).Add(new(big.Int).Mul(k, v), new(big.Int).Exp(srpG, b, srpN))
			bigB.Mod(bigB, srpN)
			srvB = srpPad(bigB)
			f.reply(fc, ftPSNext, tlvItem{tlvState, []byte{2}}, tlvItem{tlvPublicKey, srvB}, tlvItem{tlvSalt, srvSalt})
		case ftPSNext:
			m, ok := f.pd(body)
			if !ok {
				return
			}
			switch m[tlvState][0] {
			case 3:
				A := new(big.Int).SetBytes(m[tlvPublicKey])
				u := new(big.Int).SetBytes(srpHash(srpPad(A), srpPad(bigB)))
				s := new(big.Int).Exp(new(big.Int).Mul(A, new(big.Int).Exp(v, u, srpN)), b, srpN)
				key = srpHash(s.Bytes())
				hN, hg := srpHash(srpN.Bytes()), srpHash(srpG.Bytes())
				xor := make([]byte, len(hN))
				for i := range xor {
					xor[i] = hN[i] ^ hg[i]
				}
				want := srpHash(xor, srpHash([]byte(srpUser)), srvSalt, A.Bytes(), bigB.Bytes(), key)
				if subtle.ConstantTimeCompare(want, m[tlvProof]) != 1 {
					f.reply(fc, ftPSNext, tlvItem{tlvState, []byte{4}}, tlvItem{tlvError, []byte{hapErrAuthentication}})
					return
				}
				f.reply(fc, ftPSNext, tlvItem{tlvState, []byte{4}}, tlvItem{tlvProof, srpHash(A.Bytes(), m[tlvProof], key)})
			case 5:
				ek := hkdfSHA512(key, []byte("Pair-Setup-Encrypt-Salt"), []byte("Pair-Setup-Encrypt-Info"), 32)
				plain, err := aeadOpen(ek, hapNonce("PS-Msg05"), m[tlvEncryptedData], nil)
				if err != nil {
					return
				}
				in, _ := decodeTLV8(plain)
				cs := hkdfSHA512(key, []byte("Pair-Setup-Controller-Sign-Salt"), []byte("Pair-Setup-Controller-Sign-Info"), 32)
				if !ed25519.Verify(in[tlvPublicKey], append(append(append([]byte{}, cs...), in[tlvIdentifier]...), in[tlvPublicKey]...), in[tlvSignature]) {
					f.t.Error("fake: controller signature wrong")
					return
				}
				f.mu.Lock()
				f.paired[string(in[tlvIdentifier])] = in[tlvPublicKey]
				f.mu.Unlock()
				pub := f.key.Public().(ed25519.PublicKey)
				as := hkdfSHA512(key, []byte("Pair-Setup-Accessory-Sign-Salt"), []byte("Pair-Setup-Accessory-Sign-Info"), 32)
				inner := encodeTLV8(tlvItem{tlvIdentifier, []byte(f.id)}, tlvItem{tlvPublicKey, pub},
					tlvItem{tlvSignature, ed25519.Sign(f.key, append(append(append([]byte{}, as...), f.id...), pub...))})
				f.reply(fc, ftPSNext, tlvItem{tlvState, []byte{6}}, tlvItem{tlvEncryptedData, aeadSeal(ek, hapNonce("PS-Msg06"), inner, nil)})
			}
		case ftPVStart:
			m, ok := f.pd(body)
			if !ok {
				return
			}
			clientPub = m[tlvPublicKey]
			priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
			accPub = priv.PublicKey().Bytes()
			cp, err := ecdh.X25519().NewPublicKey(clientPub)
			if err != nil {
				return
			}
			shared, _ = priv.ECDH(cp)
			ek := hkdfSHA512(shared, []byte("Pair-Verify-Encrypt-Salt"), []byte("Pair-Verify-Encrypt-Info"), 32)
			inner := encodeTLV8(tlvItem{tlvIdentifier, []byte(f.id)},
				tlvItem{tlvSignature, ed25519.Sign(f.key, append(append(append([]byte{}, accPub...), f.id...), clientPub...))})
			f.reply(fc, ftPVNext, tlvItem{tlvState, []byte{2}}, tlvItem{tlvPublicKey, accPub},
				tlvItem{tlvEncryptedData, aeadSeal(ek, hapNonce("PV-Msg02"), inner, nil)})
		case ftPVNext:
			m, ok := f.pd(body)
			if !ok {
				return
			}
			ek := hkdfSHA512(shared, []byte("Pair-Verify-Encrypt-Salt"), []byte("Pair-Verify-Encrypt-Info"), 32)
			plain, err := aeadOpen(ek, hapNonce("PV-Msg03"), m[tlvEncryptedData], nil)
			if err != nil {
				return
			}
			in, _ := decodeTLV8(plain)
			f.mu.Lock()
			ltpk := f.paired[string(in[tlvIdentifier])]
			f.mu.Unlock()
			if ltpk == nil || !ed25519.Verify(ltpk, append(append(append([]byte{}, clientPub...), in[tlvIdentifier]...), accPub...), in[tlvSignature]) {
				f.reply(fc, ftPVNext, tlvItem{tlvState, []byte{4}}, tlvItem{tlvError, []byte{hapErrAuthentication}})
				return
			}
			f.reply(fc, ftPVNext, tlvItem{tlvState, []byte{4}})
			f.mu.Lock()
			f.verifies++
			f.mu.Unlock()
			// keys: the server's out is the client's in
			if err := fc.setKeys(hkdfSHA512(shared, nil, []byte("ServerEncrypt-main"), 32), hkdfSHA512(shared, nil, []byte("ClientEncrypt-main"), 32)); err != nil {
				return
			}
			f.commands(fc)
			return
		}
	}
}

func (f *fakeATV) commands(fc *frameConn) {
	f.mu.Lock()
	f.sessions = append(f.sessions, fc)
	f.mu.Unlock()
	for {
		t, body, err := fc.read()
		if err != nil {
			return
		}
		if t != ftEOPACK {
			continue
		}
		v, err := opackDecode(body)
		if err != nil {
			return
		}
		m := v.(map[string]any)
		name, _ := m["_i"].(string)
		c, _ := m["_c"].(map[string]any)
		if m["_t"] == int64(msgEvent) { // events are not answered
			f.mu.Lock()
			f.events = append(f.events, m)
			f.mu.Unlock()
			continue
		}
		resp := map[string]any{"_t": 3, "_x": m["_x"], "_i": name}
		res := map[string]any{}
		f.mu.Lock()
		f.requests = append(f.requests, name)
		switch {
		case name == f.rejectName:
			resp["_em"] = "not supported"
		case name == "FetchAttentionState" && f.noAttention:
			f.mu.Unlock()
			continue
		case name == "FetchAttentionState":
			res["state"] = f.attention
		case name == "FetchLaunchableApplicationsEvent":
			for id, n := range f.apps {
				res[id] = n
			}
		case name == "_hidC":
			dir := "down"
			if c["_hBtS"] == int64(2) {
				dir = "up"
			}
			code, _ := c["_hidC"].(int64)
			f.hid = append(f.hid, fmt.Sprintf("%d:%s", code, dir))
			if dir == "up" && code == hidSleep {
				f.attention = statusAsleep
			}
			if dir == "up" && code == hidWake {
				f.attention = statusAwake
			}
		case name == "_launchApp":
			id, _ := c["_bundleID"].(string)
			f.launched = append(f.launched, id)
		case name == "_systemInfo":
			f.sysInfo = c
		case name == "_sessionStart", name == "_touchStart", name == "TVRCSessionStart":
		default:
			resp["_em"] = "unknown request"
		}
		f.mu.Unlock()
		resp["_c"] = res
		raw, _ := opackEncode(resp)
		if fc.write(ftEOPACK, raw) != nil {
			return
		}
	}
}

func (f *fakeATV) setAttention(s int64) { f.mu.Lock(); f.attention = s; f.mu.Unlock() }

func (f *fakeATV) hidLog() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.hid...)
}

// pairFake pairs with the fake and returns the credentials.
func pairFake(t *testing.T, f *fakeATV, pin string) (credentials, error) {
	t.Helper()
	p, err := startPairing(context.Background(), defaultDial, "127.0.0.1", f.port())
	if err != nil {
		t.Fatal(err)
	}
	return p.finish(pin)
}

func mustPair(t *testing.T, f *fakeATV) credentials {
	t.Helper()
	c, err := pairFake(t, f, f.pin)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// recSink records everything the plugin reports.
type recSink struct {
	mu      sync.Mutex
	devices map[string]pluginsdk.Device
	removed []string
	states  map[string]recState
	logs    []string
}

type recState struct {
	avail  pluginsdk.Availability
	reason string
	val    map[string]any
}

func newRecSink() *recSink {
	return &recSink{devices: map[string]pluginsdk.Device{}, states: map[string]recState{}}
}

func (s *recSink) UpsertDevice(d pluginsdk.Device) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.devices[d.ExternalID] = d
	return nil
}

func (s *recSink) RemoveDevice(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.devices, id)
	s.removed = append(s.removed, id)
	return nil
}

func (s *recSink) StateWithReason(id string, a pluginsdk.Availability, reason string, rep any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := recState{avail: a, reason: reason}
	if m, ok := rep.(map[string]any); ok {
		st.val = m
	} else if old, ok := s.states[id]; ok && rep == nil {
		st.val = old.val // nil keeps the last value
	}
	s.states[id] = st
	return nil
}

func (s *recSink) Logf(level, format string, args ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.logs = append(s.logs, level+": "+fmt.Sprintf(format, args...))
}

func (s *recSink) state(id string) (recState, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.states[id]
	return st, ok
}

func (s *recSink) allLogs() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(s.logs, "\n")
}

func (s *recSink) device(id string) (pluginsdk.Device, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.devices[id]
	return d, ok
}

// waitFor polls cond for a few seconds.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

func hexOf(b []byte) string { return hex.EncodeToString(b) }
