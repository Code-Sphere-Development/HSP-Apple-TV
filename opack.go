package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sort"
)

// OPACK is the binary serialisation of Apple's Companion protocol. Only the
// types the plugin needs are produced: dictionaries (sorted by key, so the
// output is deterministic), arrays, strings, byte strings, integers, floats,
// booleans and null. The decoder also reads what Apple devices send: all
// integer widths, UUIDs, dates (as float), terminated containers and
// back references to earlier objects.

const maxOpackDepth = 16

func opackEncode(v any) ([]byte, error) { return appendOpack(nil, v, 0) }

func appendOpack(b []byte, v any, depth int) ([]byte, error) {
	if depth > maxOpackDepth {
		return nil, errors.New("opack: nested too deeply")
	}
	switch x := v.(type) {
	case nil:
		return append(b, 0x04), nil
	case bool:
		if x {
			return append(b, 0x01), nil
		}
		return append(b, 0x02), nil
	case int:
		return appendOpackInt(b, int64(x)), nil
	case int64:
		return appendOpackInt(b, x), nil
	case float64:
		b = append(b, 0x36)
		return binary.LittleEndian.AppendUint64(b, math.Float64bits(x)), nil
	case string:
		return appendOpackBlob(b, 0x40, 0x61, []byte(x)), nil
	case []byte:
		return appendOpackBlob(b, 0x70, 0x91, x), nil
	case []any:
		if len(x) > 14 {
			b = append(b, 0xdf)
		} else {
			b = append(b, 0xd0+byte(len(x)))
		}
		var err error
		for _, e := range x {
			if b, err = appendOpack(b, e, depth+1); err != nil {
				return nil, err
			}
		}
		if len(x) > 14 {
			b = append(b, 0x03)
		}
		return b, nil
	case map[string]any:
		if len(x) > 14 {
			b = append(b, 0xef)
		} else {
			b = append(b, 0xe0+byte(len(x)))
		}
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var err error
		for _, k := range keys {
			b = appendOpackBlob(b, 0x40, 0x61, []byte(k))
			if b, err = appendOpack(b, x[k], depth+1); err != nil {
				return nil, err
			}
		}
		if len(x) > 14 {
			b = append(b, 0x03)
		}
		return b, nil
	}
	return nil, fmt.Errorf("opack: cannot encode %T", v)
}

func appendOpackInt(b []byte, n int64) []byte {
	switch {
	case n >= 0 && n <= 39:
		return append(b, 0x08+byte(n))
	case n >= 0 && n <= 0xff:
		return append(b, 0x30, byte(n))
	case n >= 0 && n <= 0xffff:
		return binary.LittleEndian.AppendUint16(append(b, 0x31), uint16(n))
	case n >= 0 && n <= 0xffffffff:
		return binary.LittleEndian.AppendUint32(append(b, 0x32), uint32(n))
	}
	return binary.LittleEndian.AppendUint64(append(b, 0x33), uint64(n))
}

// appendOpackBlob writes a string (base 0x40, long form 0x61) or byte string
// (base 0x70, long form 0x91): up to 32 bytes the length is part of the tag.
func appendOpackBlob(b []byte, short, long byte, data []byte) []byte {
	n := len(data)
	switch {
	case n <= 0x20:
		b = append(b, short+byte(n))
	case n <= 0xff:
		b = append(b, long, byte(n))
	case n <= 0xffff:
		b = binary.LittleEndian.AppendUint16(append(b, long+1), uint16(n))
	default:
		b = binary.LittleEndian.AppendUint32(append(b, long+2), uint32(n))
	}
	return append(b, data...)
}

// opackDecode reads one value; trailing bytes are an error.
func opackDecode(b []byte) (any, error) {
	d := &opackReader{b: b}
	v, err := d.read(0)
	if err != nil {
		return nil, err
	}
	if d.pos != len(b) {
		return nil, errors.New("opack: trailing bytes")
	}
	return v, nil
}

type opackReader struct {
	b    []byte
	pos  int
	objs []any // objects a back reference can point to
}

var errOpackShort = errors.New("opack: truncated")

func (d *opackReader) take(n int) ([]byte, error) {
	if n < 0 || d.pos+n > len(d.b) {
		return nil, errOpackShort
	}
	s := d.b[d.pos : d.pos+n]
	d.pos += n
	return s, nil
}

func (d *opackReader) uint(n int) (uint64, error) {
	s, err := d.take(n)
	if err != nil {
		return 0, err
	}
	var buf [8]byte
	copy(buf[:], s)
	return binary.LittleEndian.Uint64(buf[:]), nil
}

func (d *opackReader) remember(v any) any {
	if len(d.objs) < 4096 {
		d.objs = append(d.objs, v)
	}
	return v
}

func (d *opackReader) read(depth int) (any, error) {
	if depth > maxOpackDepth {
		return nil, errors.New("opack: nested too deeply")
	}
	t, err := d.take(1)
	if err != nil {
		return nil, err
	}
	tag := t[0]
	switch {
	case tag == 0x01:
		return true, nil
	case tag == 0x02:
		return false, nil
	case tag == 0x04:
		return nil, nil
	case tag == 0x05: // UUID
		s, err := d.take(16)
		if err != nil {
			return nil, err
		}
		return d.remember(append([]byte(nil), s...)), nil
	case tag == 0x06: // date: seconds as float64
		n, err := d.uint(8)
		if err != nil {
			return nil, err
		}
		return d.remember(math.Float64frombits(n)), nil
	case tag >= 0x08 && tag <= 0x2f:
		return int64(tag - 0x08), nil
	case tag >= 0x30 && tag <= 0x33:
		size := 1 << (tag - 0x30)
		n, err := d.uint(size)
		if err != nil {
			return nil, err
		}
		return d.remember(int64(n)), nil // 8 bytes: two's complement
	case tag == 0x35:
		n, err := d.uint(4)
		if err != nil {
			return nil, err
		}
		return d.remember(float64(math.Float32frombits(uint32(n)))), nil
	case tag == 0x36:
		n, err := d.uint(8)
		if err != nil {
			return nil, err
		}
		return d.remember(math.Float64frombits(n)), nil
	case tag >= 0x40 && tag <= 0x64:
		n, err := d.blobLen(tag, 0x40, 0x61)
		if err != nil {
			return nil, err
		}
		s, err := d.take(n)
		if err != nil {
			return nil, err
		}
		return d.remember(string(s)), nil
	case tag >= 0x70 && tag <= 0x94:
		n, err := d.blobLen(tag, 0x70, 0x91)
		if err != nil {
			return nil, err
		}
		s, err := d.take(n)
		if err != nil {
			return nil, err
		}
		return d.remember(append([]byte(nil), s...)), nil
	case tag >= 0xa0 && tag <= 0xbf: // back reference, index in the tag
		return d.ref(int(tag - 0xa0))
	case tag >= 0xc1 && tag <= 0xc4: // back reference, index in 1-4 bytes
		n, err := d.uint(int(tag - 0xc0))
		if err != nil {
			return nil, err
		}
		return d.ref(int(n))
	case tag >= 0xd0 && tag <= 0xdf:
		return d.array(depth, tag)
	case tag >= 0xe0 && tag <= 0xef:
		return d.dict(depth, tag)
	}
	return nil, fmt.Errorf("opack: unknown tag 0x%02x", tag)
}

func (d *opackReader) ref(i int) (any, error) {
	if i < 0 || i >= len(d.objs) {
		return nil, errors.New("opack: bad back reference")
	}
	return d.objs[i], nil
}

// blobLen is the length of a string or byte string with the given tag.
func (d *opackReader) blobLen(tag, short, long byte) (int, error) {
	if tag <= short+0x20 {
		return int(tag - short), nil
	}
	n, err := d.uint(1 << (tag - long))
	if err != nil {
		return 0, err
	}
	if n > uint64(len(d.b)) {
		return 0, errOpackShort
	}
	return int(n), nil
}

func (d *opackReader) array(depth int, tag byte) (any, error) {
	out := []any{}
	count := int(tag - 0xd0)
	for i := 0; tag == 0xdf || i < count; i++ {
		if tag == 0xdf && d.pos < len(d.b) && d.b[d.pos] == 0x03 {
			d.pos++
			return out, nil
		}
		v, err := d.read(depth + 1)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func (d *opackReader) dict(depth int, tag byte) (any, error) {
	out := map[string]any{}
	count := int(tag - 0xe0)
	for i := 0; tag == 0xef || i < count; i++ {
		if tag == 0xef && d.pos < len(d.b) && d.b[d.pos] == 0x03 {
			d.pos++
			return out, nil
		}
		k, err := d.read(depth + 1)
		if err != nil {
			return nil, err
		}
		ks, ok := k.(string)
		if !ok {
			return nil, errors.New("opack: dictionary key is not a string")
		}
		v, err := d.read(depth + 1)
		if err != nil {
			return nil, err
		}
		out[ks] = v
	}
	return out, nil
}
