package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/ipv4"
)

// Discovery of Apple TVs with multicast DNS. The plugin sends one query for
// the services below from an ephemeral port (so responders answer by unicast
// and no multicast group has to be joined) on every private IPv4 interface
// and collects PTR, SRV, TXT and A records for a bounded time.

const (
	svcCompanion = "_companion-link._tcp.local."
	svcAirPlay   = "_airplay._tcp.local."

	mdnsWait       = 3 * time.Second
	maxMDNSPackets = 400
	maxInstances   = 64
)

var mdnsGroup = netip.MustParseAddrPort("224.0.0.251:5353")

// foundDevice is an Apple TV seen on the network.
type foundDevice struct {
	Name  string
	Host  string // IPv4 address
	Port  int    // Companion port
	Model string // e.g. AppleTV11,1
	MAC   string // AirPlay "deviceid", "" if unknown
}

// mdnsTarget is where a query goes: through iface to addr (iface nil: plain send).
type mdnsTarget struct {
	iface *net.Interface
	addr  netip.AddrPort
}

type mdnsConfig struct {
	targets func() []mdnsTarget
	wait    time.Duration
	allow   func(netip.Addr) bool // accepted source and record addresses
}

func privateAddr(a netip.Addr) bool {
	a = a.Unmap()
	return a.Is4() && (a.IsPrivate() || a.IsLinkLocalUnicast())
}

func defaultMDNS() mdnsConfig {
	return mdnsConfig{targets: systemTargets, wait: mdnsWait, allow: privateAddr}
}

// systemTargets is the multicast group on every interface that is up, can
// multicast and has a private IPv4 address.
func systemTargets() []mdnsTarget {
	ifs, _ := net.Interfaces()
	var out []mdnsTarget
	for i := range ifs {
		ifi := ifs[i]
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagMulticast == 0 || ifi.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := ifi.Addrs()
		for _, a := range addrs {
			if p, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(p.IP); ok && privateAddr(ip) {
					out = append(out, mdnsTarget{iface: &ifi, addr: mdnsGroup})
					break
				}
			}
		}
	}
	return out
}

func buildQuery() ([]byte, error) {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	for _, s := range []string{svcCompanion, svcAirPlay} {
		name, err := dnsmessage.NewName(s)
		if err != nil {
			return nil, err
		}
		// class IN with the "unicast response" bit
		if err := b.Question(dnsmessage.Question{Name: name, Type: dnsmessage.TypePTR, Class: dnsmessage.Class(1 | 0x8000)}); err != nil {
			return nil, err
		}
	}
	return b.Finish()
}

type svcRecord struct {
	target string
	port   int
	txt    map[string]string
	src    netip.Addr
}

// mdnsState accumulates the records of all responses.
type mdnsState struct {
	inst map[string]map[string]*svcRecord // service -> instance -> record
	addr map[string][]netip.Addr          // host name -> addresses
	seen map[string]map[string]bool       // service -> instance names from PTR
}

func newMDNSState() *mdnsState {
	return &mdnsState{inst: map[string]map[string]*svcRecord{svcCompanion: {}, svcAirPlay: {}},
		addr: map[string][]netip.Addr{}, seen: map[string]map[string]bool{svcCompanion: {}, svcAirPlay: {}}}
}

func (s *mdnsState) record(svc, instance string, src netip.Addr) *svcRecord {
	r := s.inst[svc][instance]
	if r == nil {
		if len(s.inst[svc]) >= maxInstances {
			return nil
		}
		r = &svcRecord{txt: map[string]string{}, src: src}
		s.inst[svc][instance] = r
	}
	return r
}

// add reads one response packet.
func (s *mdnsState) add(pkt []byte, src netip.Addr, allow func(netip.Addr) bool) {
	var p dnsmessage.Parser
	h, err := p.Start(pkt)
	if err != nil || !h.Response {
		return
	}
	_ = p.SkipAllQuestions()
	// a damaged tail still leaves the readable records
	rrs, _ := p.AllAnswers()
	_ = p.SkipAllAuthorities()
	more, _ := p.AllAdditionals()
	rrs = append(rrs, more...)
	for _, rr := range rrs {
		name := strings.ToLower(rr.Header.Name.String())
		switch b := rr.Body.(type) {
		case *dnsmessage.PTRResource:
			if name == svcCompanion || name == svcAirPlay {
				inst := b.PTR.String()
				if len(s.seen[name]) < maxInstances {
					s.seen[name][inst] = true
				}
				s.record(name, inst, src)
			}
		case *dnsmessage.SRVResource:
			if svc, ok := serviceOf(name); ok {
				if r := s.record(svc, rr.Header.Name.String(), src); r != nil {
					r.target, r.port = strings.ToLower(b.Target.String()), int(b.Port)
				}
			}
		case *dnsmessage.TXTResource:
			if svc, ok := serviceOf(name); ok {
				if r := s.record(svc, rr.Header.Name.String(), src); r != nil {
					for _, kv := range b.TXT {
						k, v, _ := strings.Cut(kv, "=")
						r.txt[strings.ToLower(k)] = v
					}
				}
			}
		case *dnsmessage.AResource:
			if ip := netip.AddrFrom4(b.A); allow(ip) && len(s.addr[name]) < 8 {
				s.addr[name] = append(s.addr[name], ip)
			}
		}
	}
}

func serviceOf(name string) (string, bool) {
	for _, svc := range []string{svcCompanion, svcAirPlay} {
		if strings.HasSuffix(name, "."+svc) {
			return svc, true
		}
	}
	return "", false
}

func instanceLabel(instance, svc string) string {
	if i := strings.LastIndex(strings.ToLower(instance), "."+svc); i > 0 {
		instance = instance[:i]
	}
	return strings.TrimSpace(strings.ReplaceAll(instance, `\ `, " "))
}

func (s *mdnsState) hostOf(r *svcRecord, allow func(netip.Addr) bool) (netip.Addr, bool) {
	for _, a := range s.addr[r.target] {
		return a, true
	}
	if allow(r.src) {
		return r.src, true
	}
	return netip.Addr{}, false
}

// devices joins the Companion records with the AirPlay records of the same
// address and keeps Apple TVs, sorted by name.
func (s *mdnsState) devices(allow func(netip.Addr) bool) []foundDevice {
	airplay := map[netip.Addr]*svcRecord{}
	for _, r := range s.inst[svcAirPlay] {
		if a, ok := s.hostOf(r, allow); ok && r.port != 0 {
			airplay[a] = r
		}
	}
	byHost := map[string]foundDevice{}
	for inst, r := range s.inst[svcCompanion] {
		a, ok := s.hostOf(r, allow)
		if !ok || r.port < 1 || r.port > 65535 {
			continue
		}
		d := foundDevice{Name: instanceLabel(inst, svcCompanion), Host: a.String(), Port: r.port, Model: r.txt["rpmd"]}
		if ap := airplay[a]; ap != nil {
			if m := ap.txt["model"]; m != "" {
				d.Model = m
			}
			d.MAC = strings.ToLower(ap.txt["deviceid"])
		}
		if !strings.HasPrefix(d.Model, "AppleTV") {
			continue // iPhones, Macs and HomePods also announce Companion
		}
		if d.Name == "" {
			d.Name = d.Model
		}
		byHost[d.Host] = d
	}
	out := make([]foundDevice, 0, len(byHost))
	for _, d := range byHost {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		if a, b := strings.ToLower(out[i].Name), strings.ToLower(out[j].Name); a != b {
			return a < b
		}
		return out[i].Host < out[j].Host
	})
	return out
}

// discoverApple searches the network for Apple TVs for cfg.wait.
func discoverApple(ctx context.Context, cfg mdnsConfig) ([]foundDevice, error) {
	targets := cfg.targets()
	if len(targets) == 0 {
		return nil, errors.New("no usable network interface")
	}
	query, err := buildQuery()
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	pc := ipv4.NewPacketConn(conn)
	send := func() {
		for _, t := range targets {
			if t.iface != nil {
				_ = pc.SetMulticastInterface(t.iface)
			}
			_, _ = conn.WriteToUDPAddrPort(query, t.addr)
		}
	}
	send()
	deadline := time.Now().Add(cfg.wait)
	resend := time.Now().Add(cfg.wait / 3)
	st := newMDNSState()
	buf := make([]byte, 9000)
	for n := 0; n < maxMDNSPackets && time.Now().Before(deadline) && ctx.Err() == nil; {
		next := min(deadline.UnixNano(), time.Now().Add(250*time.Millisecond).UnixNano())
		_ = conn.SetReadDeadline(time.Unix(0, next))
		m, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				if !resend.IsZero() && time.Now().After(resend) {
					send()
					resend = time.Time{}
				}
				continue
			}
			return nil, err
		}
		n++
		if src := from.Addr().Unmap(); cfg.allow(src) {
			st.add(buf[:m], src, cfg.allow)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return st.devices(cfg.allow), nil
}
