package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"math/big"
	mrand "math/rand/v2"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestTLV8RoundTripAndFragments(t *testing.T) {
	long := bytes.Repeat([]byte{0xab}, 700)
	enc := encodeTLV8(tlvItem{tlvState, []byte{1}}, tlvItem{tlvPublicKey, long}, tlvItem{tlvMethod, nil})
	// 700 bytes: 255 + 255 + 190 fragments
	if len(enc) != 3+(2+255)*2+2+190+2 {
		t.Fatalf("encoded length %d", len(enc))
	}
	m, err := decodeTLV8(enc)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(m[tlvPublicKey], long) || m[tlvState][0] != 1 || len(m[tlvMethod]) != 0 {
		t.Errorf("decoded %v", m)
	}
	for _, bad := range [][]byte{{1}, {1, 5, 1, 2}} {
		if _, err := decodeTLV8(bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}

func TestOpackKnownEncodings(t *testing.T) {
	cases := []struct {
		v    any
		want []byte
	}{
		{nil, []byte{0x04}},
		{true, []byte{0x01}},
		{false, []byte{0x02}},
		{5, []byte{0x0d}},
		{39, []byte{0x2f}},
		{40, []byte{0x30, 40}},
		{300, []byte{0x31, 0x2c, 0x01}},
		{70000, []byte{0x32, 0x70, 0x11, 0x01, 0x00}},
		{"hello", append([]byte{0x45}, "hello"...)},
		{[]byte{1, 2}, []byte{0x72, 1, 2}},
		{[]any{1, "a"}, []byte{0xd2, 0x09, 0x41, 'a'}},
		{map[string]any{"_i": "x"}, []byte{0xe1, 0x42, '_', 'i', 0x41, 'x'}},
		{1.5, []byte{0x36, 0, 0, 0, 0, 0, 0, 0xf8, 0x3f}},
	}
	for _, c := range cases {
		got, err := opackEncode(c.v)
		if err != nil || !bytes.Equal(got, c.want) {
			t.Errorf("encode %v = %x (%v), want %x", c.v, got, err, c.want)
		}
	}
}

func TestOpackRoundTrip(t *testing.T) {
	long := strings.Repeat("x", 300)
	arr := make([]any, 20)
	for i := range arr {
		arr[i] = int64(i * 100)
	}
	in := map[string]any{
		"_i": "FetchAttentionState", "_x": int64(1234567), "_t": int64(2), "neg": int64(-5),
		"data": bytes.Repeat([]byte{7}, 50), "long": long, "arr": arr, "f": 12.25, "ok": true, "none": nil,
		"nested": map[string]any{"a": []any{int64(1), "b"}},
	}
	raw, err := opackEncode(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := opackDecode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(out, in) {
		t.Errorf("round trip changed the value:\n%v\n%v", out, in)
	}
	// encoding is deterministic (sorted keys)
	raw2, _ := opackEncode(in)
	if !bytes.Equal(raw, raw2) {
		t.Error("encoding is not deterministic")
	}
}

func TestOpackDecodeFromDevice(t *testing.T) {
	// terminated array and dict, back reference to an earlier string
	v, err := opackDecode([]byte{0xdf, 0x08, 0x09, 0x03})
	if err != nil || !reflect.DeepEqual(v, []any{int64(0), int64(1)}) {
		t.Errorf("terminated array = %v, %v", v, err)
	}
	// {"ab": "x", "cd": ref0 -> "ab"}
	raw := []byte{0xe2, 0x42, 'a', 'b', 0x41, 'x', 0x42, 'c', 'd', 0xa0}
	v, err = opackDecode(raw)
	if err != nil || !reflect.DeepEqual(v, map[string]any{"ab": "x", "cd": "ab"}) {
		t.Errorf("back reference = %v, %v", v, err)
	}
	// 8 byte integer is signed
	v, err = opackDecode([]byte{0x33, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	if err != nil || v != int64(-1) {
		t.Errorf("int64 = %v, %v", v, err)
	}
}

func TestOpackRejectsBadInput(t *testing.T) {
	bad := [][]byte{
		{}, {0x45, 'a'}, {0xe1, 0x08, 0x08}, {0xff}, {0xa5}, {0x04, 0x04}, {0x91, 0xff, 1},
		bytes.Repeat([]byte{0xd1}, 100), // nested too deeply
	}
	for _, b := range bad {
		if _, err := opackDecode(b); err == nil {
			t.Errorf("%x accepted", b)
		}
	}
	if _, err := opackEncode(struct{}{}); err == nil {
		t.Error("unsupported type encoded")
	}
	// random garbage never panics
	r := mrand.New(mrand.NewPCG(1, 2))
	for i := 0; i < 5000; i++ {
		b := make([]byte, r.IntN(40))
		for j := range b {
			b[j] = byte(r.IntN(256))
		}
		_, _ = opackDecode(b)
	}
}

func TestSRPPrime(t *testing.T) {
	if srpN.BitLen() != 3072 {
		t.Fatalf("N has %d bits", srpN.BitLen())
	}
	if !srpN.ProbablyPrime(10) {
		t.Error("N is not prime")
	}
	q := new(big.Int).Rsh(srpN, 1)
	if !q.ProbablyPrime(10) {
		t.Error("N is not a safe prime")
	}
}

func TestSRPRejectsBadServerKey(t *testing.T) {
	c, _ := newSRPClient(rand.Reader)
	if _, err := c.respond([]byte("salt"), nil, "1234"); err == nil {
		t.Error("empty server key accepted")
	}
	if _, err := c.respond([]byte("salt"), srpN.Bytes(), "1234"); err == nil {
		t.Error("B = N accepted")
	}
	if c.verifyServer([]byte("x")) {
		t.Error("proof accepted before the key exchange")
	}
}

func TestPairSetupAndVerify(t *testing.T) {
	f := newFakeATV(t, "4321")
	creds := mustPair(t, f)
	if err := creds.valid(); err != nil {
		t.Fatal(err)
	}
	if creds.AccessoryID != f.id || !bytes.Equal(creds.AccessoryLTPK, f.key.Public().(ed25519.PublicKey)) {
		t.Error("accessory identity not taken over")
	}
	f.mu.Lock()
	known := f.paired[creds.ClientID]
	f.mu.Unlock()
	if !bytes.Equal(known, ed25519.NewKeyFromSeed(creds.Seed).Public().(ed25519.PublicKey)) {
		t.Error("the Apple TV does not know our key")
	}
	// pair-verify with the stored credentials, encrypted requests work
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c, err := connectCompanion(ctx, defaultDial, "127.0.0.1", f.port(), creds)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.startSession(ctx, "Test", deviceEntry{ClientID: creds.ClientID}.identity()); err != nil {
		t.Fatal(err)
	}
	s, err := c.attentionState(ctx)
	if err != nil || s != statusAwake {
		t.Errorf("attention state = %d, %v", s, err)
	}
	apps, err := c.apps(ctx)
	if err != nil || len(apps) != 3 {
		t.Errorf("apps = %v, %v", apps, err)
	}
	if err := c.press(ctx, hidMenu); err != nil {
		t.Fatal(err)
	}
	if got := f.hidLog(); !reflect.DeepEqual(got, []string{"5:down", "5:up"}) {
		t.Errorf("hid = %v", got)
	}
	if _, err := c.request(ctx, "Bogus", nil); err == nil || !strings.Contains(err.Error(), "rejected") {
		t.Errorf("error response = %v", err)
	}
}

func TestPairSetupWrongPIN(t *testing.T) {
	f := newFakeATV(t, "4321")
	_, err := pairFake(t, f, "1111")
	var pe *pairError
	if !errors.As(err, &pe) || pe.code != hapErrAuthentication {
		t.Errorf("err = %v, want authentication error", err)
	}
}

func TestPairVerifyFailures(t *testing.T) {
	f := newFakeATV(t, "4321")
	creds := mustPair(t, f)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// an Apple TV that does not know us (pairing removed there)
	f.mu.Lock()
	f.paired = map[string][]byte{}
	f.mu.Unlock()
	if _, err := connectCompanion(ctx, defaultDial, "127.0.0.1", f.port(), creds); err == nil {
		t.Error("verify succeeded without a pairing")
	}
	f.mu.Lock()
	f.paired[creds.ClientID] = ed25519.NewKeyFromSeed(creds.Seed).Public().(ed25519.PublicKey)
	f.mu.Unlock()
	// a different Apple TV answering at the address (wrong accessory key)
	other := creds
	other.AccessoryLTPK = bytes.Repeat([]byte{1}, 32)
	if _, err := connectCompanion(ctx, defaultDial, "127.0.0.1", f.port(), other); err == nil {
		t.Error("verify accepted a wrong accessory key")
	}
	other = creds
	other.AccessoryID = "SOMEONE-ELSE"
	if _, err := connectCompanion(ctx, defaultDial, "127.0.0.1", f.port(), other); err == nil {
		t.Error("verify accepted a wrong accessory id")
	}
	// the genuine credentials still work
	c, err := connectCompanion(ctx, defaultDial, "127.0.0.1", f.port(), creds)
	if err != nil {
		t.Fatal(err)
	}
	c.close()
}

func TestRequestTimesOutAndFailsOnClose(t *testing.T) {
	f := newFakeATV(t, "4321")
	creds := mustPair(t, f)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c, err := connectCompanion(ctx, defaultDial, "127.0.0.1", f.port(), creds)
	if err != nil {
		t.Fatal(err)
	}
	f.dropConns()
	waitFor(t, "connection closed", func() bool { return !c.alive() })
	rctx, rcancel := context.WithTimeout(ctx, time.Second)
	defer rcancel()
	if _, err := c.request(rctx, "_systemInfo", nil); err == nil {
		t.Error("request on a closed connection succeeded")
	}
}

func TestCredentialsValidation(t *testing.T) {
	good := credentials{ClientID: "A", Seed: make([]byte, 32), AccessoryID: "B", AccessoryLTPK: make([]byte, 32)}
	if err := good.valid(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []credentials{
		{Seed: good.Seed, AccessoryID: "B", AccessoryLTPK: good.AccessoryLTPK},
		{ClientID: "A", Seed: []byte{1}, AccessoryID: "B", AccessoryLTPK: good.AccessoryLTPK},
		{ClientID: "A", Seed: good.Seed, AccessoryLTPK: good.AccessoryLTPK},
		{ClientID: "A", Seed: good.Seed, AccessoryID: "B", AccessoryLTPK: []byte{1}},
	} {
		if bad.valid() == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
}
