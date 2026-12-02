package main

import (
	"errors"
)

// TLV8 types of the HomeKit accessory protocol (HAP) pairing messages.
const (
	tlvMethod        byte = 0x00
	tlvIdentifier    byte = 0x01
	tlvSalt          byte = 0x02
	tlvPublicKey     byte = 0x03
	tlvProof         byte = 0x04
	tlvEncryptedData byte = 0x05
	tlvState         byte = 0x06
	tlvError         byte = 0x07
	tlvSignature     byte = 0x0a
)

// tlvItem is one type/value pair; encoding keeps the order of the list.
type tlvItem struct {
	typ byte
	val []byte
}

// encodeTLV8 writes the items; values longer than 255 bytes are split into
// consecutive fragments of the same type.
func encodeTLV8(items ...tlvItem) []byte {
	var out []byte
	for _, it := range items {
		v := it.val
		if len(v) == 0 {
			out = append(out, it.typ, 0)
			continue
		}
		for len(v) > 0 {
			n := min(len(v), 255)
			out = append(out, it.typ, byte(n))
			out = append(out, v[:n]...)
			v = v[n:]
		}
	}
	return out
}

// decodeTLV8 reads a TLV8 message; fragments of one type are joined. A
// truncated message is an error.
func decodeTLV8(b []byte) (map[byte][]byte, error) {
	out := map[byte][]byte{}
	for len(b) > 0 {
		if len(b) < 2 {
			return nil, errors.New("tlv8: truncated header")
		}
		typ, n := b[0], int(b[1])
		if len(b) < 2+n {
			return nil, errors.New("tlv8: truncated value")
		}
		out[typ] = append(out[typ], b[2:2+n]...)
		b = b[2+n:]
	}
	return out, nil
}
