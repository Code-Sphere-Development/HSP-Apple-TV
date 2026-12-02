package main

import (
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

// This file is the HomeKit accessory protocol (HAP) pairing as Apple TV
// speaks it inside Companion frames: pair-setup with a PIN (SRP, Ed25519
// identities) once, pair-verify (X25519) at every connection.

// credentials are the long-term keys of one paired Apple TV. They are
// secrets: stored only in the data directory, never logged or returned.
type credentials struct {
	ClientID      string // our pairing identifier
	Seed          []byte // Ed25519 seed (our long-term secret key)
	AccessoryID   string // the Apple TV's pairing identifier
	AccessoryLTPK []byte // the Apple TV's Ed25519 public key
}

func (c credentials) valid() error {
	switch {
	case c.ClientID == "" || len(c.ClientID) > 64:
		return errors.New("client id missing")
	case len(c.Seed) != ed25519.SeedSize:
		return errors.New("secret key has the wrong size")
	case c.AccessoryID == "" || len(c.AccessoryID) > 64:
		return errors.New("accessory id missing")
	case len(c.AccessoryLTPK) != ed25519.PublicKeySize:
		return errors.New("accessory key has the wrong size")
	}
	return nil
}

// pairError is an error code the Apple TV reported (TLV type 7).
type pairError struct{ code byte }

func (e *pairError) Error() string {
	return fmt.Sprintf("the Apple TV answered with pairing error %d", e.code)
}

// HAP error codes the plugin tells apart.
const (
	hapErrAuthentication byte = 2
	hapErrBackoff        byte = 3
	hapErrMaxTries       byte = 5
	hapErrUnavailable    byte = 6
	hapErrBusy           byte = 7
)

func hkdfSHA512(secret, salt, info []byte, n int) []byte {
	out := make([]byte, n)
	if _, err := io.ReadFull(hkdf.New(sha512.New, secret, salt, info), out); err != nil {
		panic(err) // only for n > 255*64
	}
	return out
}

// hapNonce is the 12 byte nonce of the pairing messages: four zero bytes and
// the 8 character label ("PS-Msg05").
func hapNonce(label string) []byte {
	return append(make([]byte, 4), label...)
}

func aeadSeal(key, nonce, plain, aad []byte) []byte {
	a, err := chacha20poly1305.New(key)
	if err != nil {
		panic(err)
	}
	return a.Seal(nil, nonce, plain, aad)
}

func aeadOpen(key, nonce, ct, aad []byte) ([]byte, error) {
	a, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	return a.Open(nil, nonce, ct, aad)
}

// checkTLV decodes a pairing message, turns a reported error into a
// *pairError and checks the state (sequence number).
func checkTLV(raw []byte, wantState byte) (map[byte][]byte, error) {
	m, err := decodeTLV8(raw)
	if err != nil {
		return nil, err
	}
	if e := m[tlvError]; len(e) == 1 {
		return nil, &pairError{e[0]}
	}
	if s := m[tlvState]; len(s) != 1 || s[0] != wantState {
		return nil, fmt.Errorf("unexpected pairing state, wanted %d", wantState)
	}
	return m, nil
}

// pairSetup runs the client side of pair-setup (M1 to M6). The steps map to
// the Companion frames PS_Start and PS_Next; the caller transports the TLVs.
type pairSetup struct {
	srp      *srpClient
	clientID string
	priv     ed25519.PrivateKey
}

func newPairSetup(r io.Reader) (*pairSetup, error) {
	c, err := newSRPClient(r)
	if err != nil {
		return nil, err
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := io.ReadFull(r, seed); err != nil {
		return nil, err
	}
	id := make([]byte, 16)
	if _, err := io.ReadFull(r, id); err != nil {
		return nil, err
	}
	id[6], id[8] = id[6]&0x0f|0x40, id[8]&0x3f|0x80 // UUID version 4
	h := fmt.Sprintf("%X", id)
	uuid := strings.Join([]string{h[0:8], h[8:12], h[12:16], h[16:20], h[20:32]}, "-")
	return &pairSetup{srp: c, clientID: uuid, priv: ed25519.NewKeyFromSeed(seed)}, nil
}

// m1 asks the Apple TV to start pairing; it shows a PIN on screen.
func (p *pairSetup) m1() []byte {
	return encodeTLV8(tlvItem{tlvMethod, []byte{0}}, tlvItem{tlvState, []byte{1}})
}

// m3 answers M2 (salt and server key) with the PIN-derived proof.
func (p *pairSetup) m3(m2 []byte, pin string) ([]byte, error) {
	m, err := checkTLV(m2, 2)
	if err != nil {
		return nil, err
	}
	if len(m[tlvSalt]) == 0 || len(m[tlvPublicKey]) == 0 || len(m[tlvPublicKey]) > srpLen {
		return nil, errors.New("pairing message M2 is incomplete")
	}
	proof, err := p.srp.respond(m[tlvSalt], m[tlvPublicKey], pin)
	if err != nil {
		return nil, err
	}
	return encodeTLV8(tlvItem{tlvState, []byte{3}}, tlvItem{tlvPublicKey, p.srp.publicKey()}, tlvItem{tlvProof, proof}), nil
}

// m5 checks the Apple TV's proof (M4) and sends our identity, encrypted.
func (p *pairSetup) m5(m4 []byte) ([]byte, error) {
	m, err := checkTLV(m4, 4)
	if err != nil {
		return nil, err
	}
	if !p.srp.verifyServer(m[tlvProof]) {
		return nil, errors.New("the Apple TV's proof is wrong")
	}
	pub := p.priv.Public().(ed25519.PublicKey)
	signSalt := hkdfSHA512(p.srp.key, []byte("Pair-Setup-Controller-Sign-Salt"), []byte("Pair-Setup-Controller-Sign-Info"), 32)
	info := append(append(append([]byte{}, signSalt...), p.clientID...), pub...)
	inner := encodeTLV8(tlvItem{tlvIdentifier, []byte(p.clientID)}, tlvItem{tlvPublicKey, pub},
		tlvItem{tlvSignature, ed25519.Sign(p.priv, info)})
	key := hkdfSHA512(p.srp.key, []byte("Pair-Setup-Encrypt-Salt"), []byte("Pair-Setup-Encrypt-Info"), 32)
	return encodeTLV8(tlvItem{tlvState, []byte{5}}, tlvItem{tlvEncryptedData, aeadSeal(key, hapNonce("PS-Msg05"), inner, nil)}), nil
}

// finish reads M6 (the Apple TV's identity), verifies its signature and
// returns the credentials to store.
func (p *pairSetup) finish(m6 []byte) (credentials, error) {
	m, err := checkTLV(m6, 6)
	if err != nil {
		return credentials{}, err
	}
	key := hkdfSHA512(p.srp.key, []byte("Pair-Setup-Encrypt-Salt"), []byte("Pair-Setup-Encrypt-Info"), 32)
	plain, err := aeadOpen(key, hapNonce("PS-Msg06"), m[tlvEncryptedData], nil)
	if err != nil {
		return credentials{}, errors.New("the Apple TV's identity could not be decrypted")
	}
	in, err := decodeTLV8(plain)
	if err != nil {
		return credentials{}, err
	}
	id, ltpk, sig := in[tlvIdentifier], in[tlvPublicKey], in[tlvSignature]
	if len(id) == 0 || len(id) > 64 || len(ltpk) != ed25519.PublicKeySize {
		return credentials{}, errors.New("the Apple TV's identity is incomplete")
	}
	accSalt := hkdfSHA512(p.srp.key, []byte("Pair-Setup-Accessory-Sign-Salt"), []byte("Pair-Setup-Accessory-Sign-Info"), 32)
	signed := append(append(append([]byte{}, accSalt...), id...), ltpk...)
	if !ed25519.Verify(ltpk, signed, sig) {
		return credentials{}, errors.New("the Apple TV's signature is wrong")
	}
	return credentials{ClientID: p.clientID, Seed: p.priv.Seed(), AccessoryID: string(id), AccessoryLTPK: ltpk}, nil
}

// verifyExchange sends one pair-verify TLV (first: the PV_Start frame, else
// PV_Next) and returns the answer's TLV.
type verifyExchange func(first bool, tlv []byte) ([]byte, error)

// pairVerify authenticates with the stored credentials and returns the
// transport keys: out encrypts what we send, in decrypts what we receive.
func pairVerify(ex verifyExchange, c credentials, r io.Reader) (out, in []byte, err error) {
	if err := c.valid(); err != nil {
		return nil, nil, err
	}
	priv, err := ecdh.X25519().GenerateKey(r)
	if err != nil {
		return nil, nil, err
	}
	pub := priv.PublicKey().Bytes()
	m2raw, err := ex(true, encodeTLV8(tlvItem{tlvState, []byte{1}}, tlvItem{tlvPublicKey, pub}))
	if err != nil {
		return nil, nil, err
	}
	m2, err := checkTLV(m2raw, 2)
	if err != nil {
		return nil, nil, err
	}
	accPub, err := ecdh.X25519().NewPublicKey(m2[tlvPublicKey])
	if err != nil {
		return nil, nil, errors.New("invalid key from the Apple TV")
	}
	shared, err := priv.ECDH(accPub)
	if err != nil {
		return nil, nil, errors.New("key agreement failed")
	}
	key := hkdfSHA512(shared, []byte("Pair-Verify-Encrypt-Salt"), []byte("Pair-Verify-Encrypt-Info"), 32)
	plain, err := aeadOpen(key, hapNonce("PV-Msg02"), m2[tlvEncryptedData], nil)
	if err != nil {
		return nil, nil, errors.New("the Apple TV's verify message could not be decrypted (pairing removed on the Apple TV?)")
	}
	inner, err := decodeTLV8(plain)
	if err != nil {
		return nil, nil, err
	}
	if string(inner[tlvIdentifier]) != c.AccessoryID {
		return nil, nil, errors.New("this is not the paired Apple TV")
	}
	signed := append(append(append([]byte{}, accPub.Bytes()...), inner[tlvIdentifier]...), pub...)
	if !ed25519.Verify(c.AccessoryLTPK, signed, inner[tlvSignature]) {
		return nil, nil, errors.New("the Apple TV's signature is wrong")
	}
	mine := append(append(append([]byte{}, pub...), c.ClientID...), accPub.Bytes()...)
	reply := encodeTLV8(tlvItem{tlvIdentifier, []byte(c.ClientID)},
		tlvItem{tlvSignature, ed25519.Sign(ed25519.NewKeyFromSeed(c.Seed), mine)})
	m4raw, err := ex(false, encodeTLV8(tlvItem{tlvState, []byte{3}},
		tlvItem{tlvEncryptedData, aeadSeal(key, hapNonce("PV-Msg03"), reply, nil)}))
	if err != nil {
		return nil, nil, err
	}
	if _, err := checkTLV(m4raw, 4); err != nil {
		return nil, nil, err
	}
	return hkdfSHA512(shared, nil, []byte("ClientEncrypt-main"), 32),
		hkdfSHA512(shared, nil, []byte("ServerEncrypt-main"), 32), nil
}

// newAEAD is a ChaCha20-Poly1305 for the Companion transport.
func newAEAD(key []byte) (cipher.AEAD, error) { return chacha20poly1305.New(key) }

var randReader io.Reader = rand.Reader
