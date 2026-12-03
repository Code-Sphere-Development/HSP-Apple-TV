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

	"golang.org/x/net/dns/dnsmessage"
)

func TestConfig(t *testing.T) {
	c, err := parseConfig(nil)
	if err != nil || c.PollSeconds != defaultPollSeconds {
		t.Fatalf("%+v %v", c, err)
	}
	if c, err = parseConfig(json.RawMessage(`{"poll_seconds": 30}`)); err != nil || c.PollSeconds != 30 {
		t.Errorf("%+v %v", c, err)
	}
	for _, bad := range []string{`{"poll_seconds": 1}`, `{"poll_seconds": 301}`, `[1]`, `{"poll_seconds":"x"}`} {
		if _, err := parseConfig(json.RawMessage(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestNames(t *testing.T) {
	for in, want := range map[string]string{"": "de", "en": "en", "EN-us": "en", "de_DE": "de", "fr": "de"} {
		if got := normalizeLocale(in); got != want {
			t.Errorf("%q -> %q", in, got)
		}
	}
	for k := range capNames {
		if capName("de", k) == "" || capName("en", k) == "" {
			t.Errorf("name %s", k)
		}
	}
	if capName("en", "state") != "Display state" || capName("de", "state") != "Anzeigezustand" {
		t.Error("names not by locale")
	}
	if stateLabelMap("en")["asleep"] != "Asleep" {
		t.Error("labels")
	}
}

func testEntry(t *testing.T) deviceEntry {
	t.Helper()
	c := credentials{ClientID: "CLIENT-1", Seed: make([]byte, 32), AccessoryID: "AB-12:cd", AccessoryLTPK: make([]byte, 32)}
	c.Seed[0] = 7
	return entryFor("Wohnzimmer", "192.168.1.30", 49153, "AppleTV11,1", "aa:bb:cc:dd:ee:ff", c)
}

func TestStoreRoundTripAndPermissions(t *testing.T) {
	dir := t.TempDir()
	s := store{dir}
	if l, err := s.load(); err != nil || l != nil {
		t.Fatalf("empty: %v %v", l, err)
	}
	b := testEntry(t)
	a := b
	a.ID, a.Name = "ZZ", "Arbeitszimmer"
	if err := s.save([]deviceEntry{b, a}); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(filepath.Join(dir, devicesFile))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v %v", st.Mode(), err)
	}
	l, err := s.load()
	if err != nil || len(l) != 2 || l[0].Name != "Arbeitszimmer" || l[1] != b {
		t.Errorf("loaded %+v %v", l, err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*.tmp-*")); len(left) != 0 {
		t.Errorf("temp files left: %v", left)
	}
	if b.extID() != "atv-ab-12-cd" {
		t.Errorf("extID %q", b.extID())
	}
}

func TestStoreInvalidDoesNotLeakKeys(t *testing.T) {
	dir := t.TempDir()
	e := testEntry(t)
	e.Port = 0
	raw, _ := json.Marshal(storeFile{Version: 1, Devices: []deviceEntry{e}})
	os.WriteFile(filepath.Join(dir, devicesFile), raw, 0o600)
	_, err := store{dir}.load()
	if err == nil || strings.Contains(err.Error(), e.Seed) || strings.Contains(err.Error(), e.LTPK) {
		t.Errorf("err = %v", err)
	}
	os.WriteFile(filepath.Join(dir, devicesFile), []byte("{"+e.Seed), 0o600)
	if _, err := (store{dir}).load(); err == nil || strings.Contains(err.Error(), e.Seed) {
		t.Errorf("err = %v", err)
	}
	if err := (store{}).save(nil); err == nil {
		t.Error("save without dir")
	}
}

// --- mDNS -----------------------------------------------------------------

func name(s string) dnsmessage.Name { return dnsmessage.MustNewName(s) }

func response(t *testing.T, ip [4]byte, inst, model, mac string, port uint16, withAirplay bool) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{Response: true, Authoritative: true})
	b.EnableCompression()
	b.StartAnswers()
	host := strings.ToLower(strings.ReplaceAll(inst, " ", "-")) + ".local."
	h := func(n string, ty dnsmessage.Type) dnsmessage.ResourceHeader {
		return dnsmessage.ResourceHeader{Name: name(n), Type: ty, Class: dnsmessage.ClassINET, TTL: 120}
	}
	b.PTRResource(h(svcCompanion, dnsmessage.TypePTR), dnsmessage.PTRResource{PTR: name(inst + "." + svcCompanion)})
	if withAirplay {
		b.PTRResource(h(svcAirPlay, dnsmessage.TypePTR), dnsmessage.PTRResource{PTR: name("ap-" + inst + "." + svcAirPlay)})
	}
	b.StartAdditionals()
	b.SRVResource(h(inst+"."+svcCompanion, dnsmessage.TypeSRV), dnsmessage.SRVResource{Port: port, Target: name(host)})
	b.TXTResource(h(inst+"."+svcCompanion, dnsmessage.TypeTXT), dnsmessage.TXTResource{TXT: []string{"rpMd=" + model}})
	if withAirplay {
		b.SRVResource(h("ap-"+inst+"."+svcAirPlay, dnsmessage.TypeSRV), dnsmessage.SRVResource{Port: 7000, Target: name(host)})
		b.TXTResource(h("ap-"+inst+"."+svcAirPlay, dnsmessage.TypeTXT), dnsmessage.TXTResource{TXT: []string{"deviceid=AA:BB:CC:DD:EE:FF", "model=" + model}})
	}
	b.AResource(h(host, dnsmessage.TypeA), dnsmessage.AResource{A: ip})
	out, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestMDNSParsing(t *testing.T) {
	st := newMDNSState()
	src := netip.MustParseAddr("192.168.1.30")
	st.add(response(t, [4]byte{192, 168, 1, 30}, "Wohnzimmer", "AppleTV11,1", "", 49153, true), src, privateAddr)
	other := netip.MustParseAddr("192.168.1.31")
	st.add(response(t, [4]byte{192, 168, 1, 31}, "Anna iPhone", "iPhone14,2", "", 50000, false), other, privateAddr)
	// a public address in a record is ignored; the packet source is used
	st.add(response(t, [4]byte{8, 8, 8, 8}, "Keller", "AppleTV6,2", "", 49200, false), netip.MustParseAddr("192.168.1.40"), privateAddr)
	// not a response, garbage
	st.add([]byte{1, 2, 3}, src, privateAddr)
	devs := st.devices(privateAddr)
	if len(devs) != 2 {
		t.Fatalf("devices = %+v", devs)
	}
	if d := devs[0]; d.Name != "Keller" || d.Host != "192.168.1.40" || d.Port != 49200 {
		t.Errorf("first = %+v", d)
	}
	if d := devs[1]; d.Name != "Wohnzimmer" || d.Host != "192.168.1.30" || d.Port != 49153 || d.Model != "AppleTV11,1" || d.MAC != "aa:bb:cc:dd:ee:ff" {
		t.Errorf("second = %+v", d)
	}
}

func TestMDNSQueryAndLoopbackResponder(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() {
		buf := make([]byte, 2000)
		n, from, err := srv.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		var p dnsmessage.Parser
		if _, err := p.Start(buf[:n]); err != nil {
			return
		}
		qs, _ := p.AllQuestions()
		if len(qs) != 2 || qs[0].Type != dnsmessage.TypePTR || qs[0].Class&0x8000 == 0 {
			return // wrong query: no answer, the test fails
		}
		srv.WriteToUDPAddrPort(response(t, [4]byte{127, 0, 0, 1}, "Test TV", "AppleTV14,1", "", 49153, true), from)
	}()
	cfg := mdnsConfig{
		targets: func() []mdnsTarget { return []mdnsTarget{{addr: srv.LocalAddr().(*net.UDPAddr).AddrPort()}} },
		wait:    600 * time.Millisecond,
		allow:   func(a netip.Addr) bool { return a.IsLoopback() },
	}
	devs, err := discoverApple(context.Background(), cfg)
	if err != nil || len(devs) != 1 || devs[0].Name != "Test TV" || devs[0].Port != 49153 {
		t.Errorf("devs = %+v, %v", devs, err)
	}
	if _, err := discoverApple(context.Background(), mdnsConfig{targets: func() []mdnsTarget { return nil }, allow: privateAddr}); err == nil {
		t.Error("no interface: no error")
	}
}

func TestPrivateAddr(t *testing.T) {
	for s, want := range map[string]bool{"192.168.1.1": true, "10.0.0.5": true, "172.16.4.4": true, "169.254.1.1": true, "8.8.8.8": false, "127.0.0.1": false, "::1": false} {
		if got := privateAddr(netip.MustParseAddr(s)); got != want {
			t.Errorf("%s = %v", s, got)
		}
	}
}
