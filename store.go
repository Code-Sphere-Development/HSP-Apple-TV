package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"
)

const devicesFile = "devices.json"

// deviceEntry is a paired Apple TV. The long-term keys are stored here (data
// directory, mode 0600) and nowhere else; they are never part of an action
// result, a log line or a state.
type deviceEntry struct {
	ID       string `json:"id"` // the Apple TV's pairing identifier (stable)
	Name     string `json:"name"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Model    string `json:"model,omitempty"`
	MAC      string `json:"mac,omitempty"` // AirPlay device id, used to find the Apple TV again
	ClientID string `json:"client_id"`
	Seed     string `json:"seed"` // hex
	LTPK     string `json:"ltpk"` // hex
	// DeviceID (_i) and PubID (_pubID) identify us in _systemInfo; created
	// once per pairing. Entries without them derive them from the client id.
	DeviceID string `json:"device_id,omitempty"`
	PubID    string `json:"pub_id,omitempty"`
}

// identity is what we tell the Apple TV about ourselves in _systemInfo.
type identity struct {
	IdsID    string // _idsID: the pairing's client id
	DeviceID string // _i: stable, never empty
	PubID    string // _pubID: a device id in MAC format
}

// identity returns the stored identity or derives a stable one from the
// client id, so entries paired before the fields existed keep working.
func (e deviceEntry) identity() identity {
	sum := sha256.Sum256([]byte("homesphere-appletv:" + e.ClientID))
	id := identity{IdsID: e.ClientID, DeviceID: e.DeviceID, PubID: e.PubID}
	if id.DeviceID == "" {
		id.DeviceID = hex.EncodeToString(sum[:6])
	}
	if id.PubID == "" {
		id.PubID = macFormat(sum[6:12])
	}
	return id
}

// macFormat formats six bytes as a locally administered unicast MAC address.
func macFormat(b []byte) string {
	m := append([]byte(nil), b[:6]...)
	m[0] = m[0]&^1 | 2
	return fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5])
}

const maxEntries = 32

func (e deviceEntry) creds() (credentials, error) {
	seed, err1 := hex.DecodeString(e.Seed)
	ltpk, err2 := hex.DecodeString(e.LTPK)
	if err1 != nil || err2 != nil {
		return credentials{}, errors.New("keys are not hex")
	}
	c := credentials{ClientID: e.ClientID, Seed: seed, AccessoryID: e.ID, AccessoryLTPK: ltpk}
	return c, c.valid()
}

func entryFor(name, host string, port int, model, mac string, c credentials) deviceEntry {
	e := deviceEntry{ID: c.AccessoryID, Name: name, Host: host, Port: port, Model: model, MAC: mac,
		ClientID: c.ClientID, Seed: hex.EncodeToString(c.Seed), LTPK: hex.EncodeToString(c.AccessoryLTPK)}
	var b [12]byte
	if _, err := randReader.Read(b[:]); err == nil { // else derived from the client id
		e.DeviceID = hex.EncodeToString(b[:6])
		e.PubID = macFormat(b[6:])
	}
	return e
}

func validName(n string) bool {
	if n == "" || utf8.RuneCountInString(n) > 64 {
		return false
	}
	for _, r := range n {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			return false
		}
	}
	return true
}

func (e deviceEntry) valid() error {
	if _, err := e.creds(); err != nil {
		return err
	}
	switch {
	case !validName(e.Name):
		return errors.New("name is empty, too long or has control characters")
	case e.Port < 1 || e.Port > 65535:
		return errors.New("port is not valid")
	case e.Host == "" || len(e.Host) > 253 || strings.ContainsAny(e.Host, " /@"):
		return errors.New("host is not valid")
	}
	return nil
}

// extID is the stable HomeSphere device ID.
func (e deviceEntry) extID() string {
	var b strings.Builder
	for _, r := range strings.ToLower(e.ID) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	return "atv-" + b.String()
}

// store keeps the Apple TVs in dir; an empty dir means no storage.
type store struct{ dir string }

type storeFile struct {
	Version int           `json:"version"`
	Devices []deviceEntry `json:"devices"`
}

// load reads the Apple TVs sorted by name; a missing file is an empty list.
// Errors never contain file contents (they hold keys).
func (s store) load() ([]deviceEntry, error) {
	if s.dir == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(filepath.Join(s.dir, devicesFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var f storeFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("%s is not valid JSON", devicesFile)
	}
	var out []deviceEntry
	for _, e := range f.Devices {
		if err := e.valid(); err != nil {
			return nil, fmt.Errorf("%s: an entry is invalid (%v)", devicesFile, err)
		}
		out = append(out, e)
	}
	sortEntries(out)
	return out, nil
}

func sortEntries(l []deviceEntry) {
	sort.Slice(l, func(i, j int) bool {
		a, b := strings.ToLower(l[i].Name), strings.ToLower(l[j].Name)
		if a != b {
			return a < b
		}
		return l[i].ID < l[j].ID
	})
}

// save writes the list atomically with mode 0600.
func (s store) save(list []deviceEntry) error {
	if s.dir == "" {
		return errors.New("the plugin has no data directory")
	}
	raw, err := json.Marshal(storeFile{Version: 1, Devices: list})
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.dir, devicesFile+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	fail := func(err error) error {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		return fail(err)
	}
	if _, err := tmp.Write(raw); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, filepath.Join(s.dir, devicesFile)); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}
