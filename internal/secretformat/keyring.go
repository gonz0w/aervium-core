// SPDX-License-Identifier: BSD-3-Clause
// Package secretformat implements the admitted M2 v1 byte formats only.
// It does not admit file custody, typed secrets or production encryption.
package secretformat

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"unicode/utf8"
)

const MaxKeyRingBytes = 16384
const maxKeys = 16

var ErrKeyRing = errors.New("invalid wrapping-key ring")

// ID is an opaque 16-byte identifier. Zero is never admitted.
type ID [16]byte

// KeyRing retains private material and has no active-key selection.
// Do not dump process memory or raw encoded rings to diagnostics.
type KeyRing struct {
	keys map[ID][32]byte
}

// String keeps ordinary formatting from exposing retained material.
func (KeyRing) String() string { return "[wrapping-key ring redacted]" }

func (r KeyRing) GoString() string { return r.String() }

// ReadKeyRing bounds a stream, including growth, before parsing. The caller must
// first establish descriptor custody; this function never opens a pathname.
// Reader errors are intentionally not wrapped: they may contain private bytes.
func ReadKeyRing(r io.Reader) (*KeyRing, error) {
	if r == nil {
		return nil, ErrKeyRing
	}
	b, err := io.ReadAll(io.LimitReader(r, MaxKeyRingBytes+1))
	if err != nil {
		return nil, ErrKeyRing
	}
	return ParseKeyRing(b)
}

// ParseKeyRing accepts only the v1 grammar, with no recursive value decoding.
func ParseKeyRing(b []byte) (*KeyRing, error) {
	if len(b) < 1 || len(b) > MaxKeyRingBytes || !utf8.Valid(b) || !pairedSurrogates(b) {
		return nil, ErrKeyRing
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if !delimiter(d, '{') {
		return nil, ErrKeyRing
	}
	ring := &KeyRing{keys: make(map[ID][32]byte)}
	seen := make(map[string]bool)
	for d.More() {
		name, ok := stringToken(d)
		if !ok || seen[name] {
			return nil, ErrKeyRing
		}
		seen[name] = true
		switch name {
		case "format":
			value, ok := stringToken(d)
			if !ok || value != "aervium-wrapping-keys" {
				return nil, ErrKeyRing
			}
		case "version":
			token, err := d.Token()
			if err != nil || token != json.Number("1") {
				return nil, ErrKeyRing
			}
		case "keys":
			if !parseEntries(d, ring) {
				return nil, ErrKeyRing
			}
		default:
			return nil, ErrKeyRing
		}
	}
	if len(seen) != 3 || !delimiter(d, '}') {
		return nil, ErrKeyRing
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, ErrKeyRing
	}
	return ring, nil
}

func parseEntries(d *json.Decoder, ring *KeyRing) bool {
	if !delimiter(d, '[') {
		return false
	}
	materials := make(map[[32]byte]bool)
	for d.More() {
		if len(ring.keys) == maxKeys || !delimiter(d, '{') {
			return false
		}
		fields := make(map[string]string)
		for d.More() {
			name, ok := stringToken(d)
			if !ok || (name != "id" && name != "key") {
				return false
			}
			if _, duplicate := fields[name]; duplicate {
				return false
			}
			value, ok := stringToken(d)
			if !ok {
				return false
			}
			fields[name] = value
		}
		if len(fields) != 2 || !delimiter(d, '}') {
			return false
		}
		id, ok := parseID(fields["id"])
		if !ok {
			return false
		}
		if _, duplicate := ring.keys[id]; duplicate {
			return false
		}
		encoded := fields["key"]
		if len(encoded) != 43 {
			return false
		}
		for i := range encoded {
			c := encoded[i]
			if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
		decoded, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
		if err != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != encoded {
			return false
		}
		var material [32]byte
		copy(material[:], decoded)
		if materials[material] {
			return false
		}
		materials[material] = true
		ring.keys[id] = material
	}
	return len(ring.keys) > 0 && delimiter(d, ']')
}

func parseID(text string) (ID, bool) {
	var id ID
	if len(text) != 32 {
		return id, false
	}
	for i := range text {
		if !(text[i] >= '0' && text[i] <= '9' || text[i] >= 'a' && text[i] <= 'f') {
			return id, false
		}
	}
	_, err := hex.Decode(id[:], []byte(text))
	return id, err == nil && id != (ID{})
}

func delimiter(d *json.Decoder, want json.Delim) bool {
	token, err := d.Token()
	return err == nil && token == want
}

func stringToken(d *json.Decoder) (string, bool) {
	token, err := d.Token()
	text, ok := token.(string)
	return text, err == nil && ok
}

// encoding/json replaces unpaired surrogates; reject them before token decoding.
// JSON syntax/escape validity is still checked by the decoder. This scan is
// iterative and bounded by the already admitted byte size.
func pairedSurrogates(b []byte) bool {
	inside := false
	for i := 0; i < len(b); i++ {
		if b[i] == '"' {
			inside = !inside
			continue
		}
		if !inside || b[i] != '\\' {
			continue
		}
		i++
		if i >= len(b) {
			return false
		}
		if b[i] != 'u' {
			continue
		}
		value, ok := escapedUnit(b, i)
		if !ok {
			return false
		}
		i += 4
		if value >= 0xdc00 && value <= 0xdfff {
			return false
		}
		if value >= 0xd800 && value <= 0xdbff {
			if i+2 >= len(b) || b[i+1] != '\\' || b[i+2] != 'u' {
				return false
			}
			next, ok := escapedUnit(b, i+2)
			if !ok || next < 0xdc00 || next > 0xdfff {
				return false
			}
			i += 6
		}
	}
	return true
}

func escapedUnit(b []byte, u int) (uint16, bool) {
	if u+4 >= len(b) {
		return 0, false
	}
	var decoded [2]byte
	if _, err := hex.Decode(decoded[:], b[u+1:u+5]); err != nil {
		return 0, false
	}
	return uint16(decoded[0])<<8 | uint16(decoded[1]), true
}

// Encode returns private canonical bytes with one final LF. It has no file
// write or startup rewrite behavior. Staged rings contain only parsed entries.
func (r *KeyRing) Encode() ([]byte, error) {
	if r == nil || len(r.keys) < 1 || len(r.keys) > maxKeys {
		return nil, ErrKeyRing
	}
	ids := make([]string, 0, len(r.keys))
	for id := range r.keys {
		ids = append(ids, hex.EncodeToString(id[:]))
	}
	sort.Strings(ids)
	var out bytes.Buffer
	out.WriteString(`{"format":"aervium-wrapping-keys","version":1,"keys":[`)
	for i, text := range ids {
		if i > 0 {
			out.WriteByte(',')
		}
		id, _ := parseID(text)
		material := r.keys[id]
		out.WriteString(`{"id":"` + text + `","key":"` + base64.RawURLEncoding.EncodeToString(material[:]) + `"}`)
	}
	out.WriteString("]}\n")
	return out.Bytes(), nil
}
