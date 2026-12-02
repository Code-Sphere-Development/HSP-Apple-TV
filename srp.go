package main

import (
	"crypto/sha512"
	"crypto/subtle"
	"errors"
	"io"
	"math/big"
)

// srpClient is the client side of SRP-6a with the 3072 bit group and SHA-512
// as used by HomeKit pairing (user name "Pair-Setup", the PIN as password).
// Hashed numbers are minimal big-endian byte strings, except in k and u,
// where they are padded to the length of N (RFC 5054).
type srpClient struct {
	a, bigA *big.Int
	key     []byte // K, set by respond
	m1      []byte
}

const (
	srpUser = "Pair-Setup"
	srpLen  = 384 // bytes of N
)

func srpHash(parts ...[]byte) []byte {
	h := sha512.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func srpPad(n *big.Int) []byte { return n.FillBytes(make([]byte, srpLen)) }

func newSRPClient(r io.Reader) (*srpClient, error) {
	buf := make([]byte, 32)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	a := new(big.Int).SetBytes(buf)
	return &srpClient{a: a, bigA: new(big.Int).Exp(srpG, a, srpN)}, nil
}

// publicKey is A, padded to 384 bytes.
func (c *srpClient) publicKey() []byte { return srpPad(c.bigA) }

// respond computes the shared key and the client proof M1 from the salt and
// the server's public key B. The password is only used here.
func (c *srpClient) respond(salt, serverKey []byte, pin string) ([]byte, error) {
	B := new(big.Int).SetBytes(serverKey)
	if new(big.Int).Mod(B, srpN).Sign() == 0 {
		return nil, errors.New("srp: invalid server key")
	}
	k := new(big.Int).SetBytes(srpHash(srpN.Bytes(), srpPad(srpG)))
	u := new(big.Int).SetBytes(srpHash(srpPad(c.bigA), srpPad(B)))
	if u.Sign() == 0 {
		return nil, errors.New("srp: invalid parameters")
	}
	x := new(big.Int).SetBytes(srpHash(salt, srpHash([]byte(srpUser+":"+pin))))
	// S = (B - k*g^x)^(a + u*x) mod N
	gx := new(big.Int).Exp(srpG, x, srpN)
	base := new(big.Int).Sub(B, new(big.Int).Mul(k, gx))
	base.Mod(base, srpN)
	exp := new(big.Int).Add(c.a, new(big.Int).Mul(u, x))
	s := new(big.Int).Exp(base, exp, srpN)
	c.key = srpHash(s.Bytes())
	hN, hg := srpHash(srpN.Bytes()), srpHash(srpG.Bytes())
	xor := make([]byte, len(hN))
	for i := range xor {
		xor[i] = hN[i] ^ hg[i]
	}
	c.m1 = srpHash(xor, srpHash([]byte(srpUser)), salt, c.bigA.Bytes(), B.Bytes(), c.key)
	return c.m1, nil
}

// verifyServer checks the server's proof M2 = H(A | M1 | K).
func (c *srpClient) verifyServer(m2 []byte) bool {
	if c.key == nil {
		return false
	}
	return subtle.ConstantTimeCompare(m2, srpHash(c.bigA.Bytes(), c.m1, c.key)) == 1
}
