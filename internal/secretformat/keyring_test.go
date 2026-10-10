// SPDX-License-Identifier: BSD-3-Clause
package secretformat

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// Public arithmetic fixtures from the admitted receipt; no generated key files.
func pattern(first, count int) []byte {
	b := make([]byte, count)
	for i := range b {
		b[i] = byte(first + i)
	}
	return b
}

func fixtureEntry(firstID, firstMaterial int) string {
	return fmt.Sprintf(`{"id":"%s","key":"%s"}`, hex.EncodeToString(pattern(firstID, 16)), base64.RawURLEncoding.EncodeToString(pattern(firstMaterial, 32)))
}

func fixtureRing(entries ...string) string {
	return `{"format":"aervium-wrapping-keys","version":1,"keys":[` + strings.Join(entries, ",") + "]}\n"
}

func fixtureContext() Context {
	c := Context{Account: "000000000001", Purpose: IAMSigning}
	copy(c.Environment[:], pattern(16, 16))
	copy(c.Record[:], pattern(32, 16))
	copy(c.WrappingKey[:], pattern(48, 16))
	return c
}

func mustRing(t testing.TB) *KeyRing {
	t.Helper()
	ring, err := ParseKeyRing([]byte(fixtureRing(fixtureEntry(48, 0), fixtureEntry(64, 32))))
	if err != nil {
		t.Fatal("synthetic ring rejected")
	}
	return ring
}

func TestKeyRingCanonical(t *testing.T) {
	raw := fixtureRing(fixtureEntry(64, 32), fixtureEntry(48, 0))
	ring, err := ReadKeyRing(strings.NewReader(raw))
	if err != nil {
		t.Fatal("valid ring rejected")
	}
	encoded, err := ring.Encode()
	if err != nil {
		t.Fatal("valid ring encoding failed")
	}
	want := fixtureRing(fixtureEntry(48, 0), fixtureEntry(64, 32))
	if string(encoded) != want {
		t.Fatal("canonical order/encoding mismatch")
	}
	receipt := loadReceipt(t)
	hash := sha256.Sum256(encoded)
	if len(encoded) != receipt.Writer.Bytes || hex.EncodeToString(hash[:]) != receipt.Writer.SHA {
		t.Fatal("approved writer fixture mismatch")
	}
	// Encoding and opening never mutate caller input or expose map storage.
	encoded[0] = 'x'
	again, err := ring.Encode()
	if err != nil || string(again) != want {
		t.Fatal("caller output aliases ring")
	}
	if raw != fixtureRing(fixtureEntry(64, 32), fixtureEntry(48, 0)) {
		t.Fatal("input changed")
	}
	for _, value := range []any{ring, *ring} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x"} {
			got := fmt.Sprintf(verb, value)
			if strings.Contains(got, "map[") || strings.Contains(got, base64.RawURLEncoding.EncodeToString(pattern(0, 32))) {
				t.Fatal("formatting exposed material")
			}
		}
	}
}

func TestKeyRingAlternateJSONAndBounds(t *testing.T) {
	entry := fixtureEntry(48, 0)
	valid := []string{
		fixtureRing(entry),
		" \r\n\t" + fixtureRing(entry) + " \t",
		`{"keys":[` + entry + `],"version":1,"format":"aervium-wrapping-keys"}`,
		strings.ReplaceAll(fixtureRing(entry), `"format"`, `"\u0066ormat"`),
		strings.ReplaceAll(fixtureRing(entry), `"key"`, `"k\u0065y"`),
		strings.ReplaceAll(fixtureRing(entry), "aervium-wrapping-keys", `\u0061ervium-wrapping-keys`),
		strings.Replace(fixtureRing(entry), "303132", `\u003303132`, 1), // first '3' escaped
	}
	id := hex.EncodeToString(pattern(48, 16))
	material := base64.RawURLEncoding.EncodeToString(pattern(0, 32))
	valid = append(valid, fixtureRing(`{"key":"`+material+`","id":"`+id+`"}`))
	for i, raw := range valid {
		if _, err := ParseKeyRing([]byte(raw)); err != nil {
			t.Fatalf("valid spelling %d rejected", i)
		}
	}
	base := fixtureRing(entry)
	atLimit := base + strings.Repeat(" ", MaxKeyRingBytes-len(base))
	if _, err := ReadKeyRing(strings.NewReader(atLimit)); err != nil {
		t.Fatal("exact byte cap rejected")
	}
	if ring, err := ReadKeyRing(strings.NewReader(atLimit + " ")); ring != nil || err != ErrKeyRing {
		t.Fatal("byte cap excess admitted")
	}
	entries := make([]string, maxKeys)
	for i := range entries {
		entries[i] = fixtureEntry(i+1, i+1)
	}
	if _, err := ParseKeyRing([]byte(fixtureRing(entries...))); err != nil {
		t.Fatal("sixteen unique keys rejected")
	}
	entries = append(entries, fixtureEntry(100, 100))
	if ring, err := ParseKeyRing([]byte(fixtureRing(entries...))); ring != nil || err != ErrKeyRing {
		t.Fatal("seventeenth key admitted")
	}
}

func TestKeyRingRejectGrammar(t *testing.T) {
	entry := fixtureEntry(48, 0)
	base := fixtureRing(entry)
	id := hex.EncodeToString(pattern(48, 16))
	material := base64.RawURLEncoding.EncodeToString(pattern(0, 32))
	cases := map[string]string{
		"empty": "", "empty-object": "{}", "null": "null", "array": "[]",
		"bom": "\xef\xbb\xbf" + base, "utf8": "\xff" + base,
		"second-value": base + base, "trailing-garbage": base + "x", "trailing-comma": strings.Replace(base, "]}", "],}", 1),
		"missing-format":         `{"version":1,"keys":[` + entry + `]}`,
		"missing-version":        `{"format":"aervium-wrapping-keys","keys":[` + entry + `]}`,
		"missing-keys":           `{"format":"aervium-wrapping-keys","version":1}`,
		"duplicate-root":         strings.Replace(base, `"version":1`, `"version":1,"version":1`, 1),
		"escaped-duplicate-root": strings.Replace(base, `"version":1`, `"version":1,"\u0076ersion":1`, 1),
		"case-field":             strings.Replace(base, `"format"`, `"Format"`, 1),
		"unknown-root":           strings.Replace(base, `"version":1`, `"version":1,"active":true`, 1),
		"wrong-format":           strings.Replace(base, "aervium-wrapping-keys", "other", 1),
		"array-format":           strings.Replace(base, `"aervium-wrapping-keys"`, `["aervium-wrapping-keys"]`, 1),
		"empty-keys":             fixtureRing(), "null-entry": fixtureRing("null"), "array-entry": fixtureRing("[]"),
		"empty-entry": fixtureRing("{}"), "unknown-entry": fixtureRing(strings.Replace(entry, `"id":`, `"active":true,"id":`, 1)),
		"duplicate-entry":         fixtureRing(strings.Replace(entry, `"id":`, `"id":"`+id+`","id":`, 1)),
		"escaped-duplicate-entry": fixtureRing(strings.Replace(entry, `"key":`, `"k\u0065y":"`+material+`","key":`, 1)),
		"missing-id":              fixtureRing(`{"key":"` + material + `"}`), "missing-key": fixtureRing(`{"id":"` + id + `"}`),
		"entry-case":   fixtureRing(strings.Replace(entry, `"key"`, `"Key"`, 1)),
		"zero-id":      strings.Replace(base, id, strings.Repeat("0", 32), 1),
		"uppercase-id": strings.Replace(base, id, strings.ToUpper(id), 1),
		"short-id":     strings.Replace(base, id, id[:31], 1), "long-id": strings.Replace(base, id, id+"0", 1),
		"nonhex-id":          strings.Replace(base, id, "g"+id[1:], 1),
		"duplicate-id":       fixtureRing(entry, fixtureEntry(48, 32)),
		"duplicate-material": fixtureRing(entry, fixtureEntry(64, 0)),
		"padded":             strings.Replace(base, material, material+"=", 1),
		"short-material":     strings.Replace(base, material, material[:42], 1),
		"long-material":      strings.Replace(base, material, material+"A", 1),
		"unused-bits":        strings.Replace(base, material, material[:42]+"9", 1),
		"std-alphabet":       strings.Replace(base, material, "/"+material[1:], 1),
		"escaped-cr":         strings.Replace(base, material, material[:20]+`\r`+material[20:], 1),
		"escaped-lf":         strings.Replace(base, material, material[:20]+`\n`+material[20:], 1),
		"space-material":     strings.Replace(base, material, " "+material[1:], 1),
		"high-surrogate":     strings.Replace(base, "aervium", `\ud800aervium`, 1),
		"low-surrogate":      strings.Replace(base, "aervium", `\udfffaervium`, 1),
		"surrogate-nonlow":   strings.Replace(base, "aervium", `\ud800\u0061ervium`, 1),
		"paired-wrong-value": strings.Replace(base, "aervium", `\ud800\udc00aervium`, 1),
		"invalid-escape":     strings.Replace(base, "aervium", `\uZZZZaervium`, 1),
		"deep":               strings.Replace(base, `"keys":[`, `"keys":[[[[[[[`, 1),
		"nested-scalar":      fixtureRing(strings.Replace(entry, `"key":"`+material+`"`, `"key":{"key":"`+material+`"}`, 1)),
	}
	for _, version := range []string{"0", "2", "1.0", "1e0", `"1"`, "null", "true", "[]", "{}"} {
		cases["version-"+version] = strings.Replace(base, `"version":1`, `"version":`+version, 1)
	}
	for _, field := range []string{"id", "key"} {
		for _, value := range []string{"null", "true", "1", "[]", "{}"} {
			original := id
			if field == "key" {
				original = material
			}
			cases[field+"-type-"+value] = fixtureRing(strings.Replace(entry, `"`+original+`"`, value, 1))
		}
	}
	for _, value := range []string{"null", "true", "1", `"text"`, "{}"} {
		cases["keys-type-"+value] = strings.Replace(base, "["+entry+"]", value, 1)
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			ring, err := ParseKeyRing([]byte(raw))
			if ring != nil || err != ErrKeyRing {
				t.Fatal("invalid grammar admitted or non-redacted error")
			}
		})
	}
	for i := 0; i < len(base)-2; i++ {
		if ring, err := ParseKeyRing([]byte(base[:i])); ring != nil || err != ErrKeyRing {
			t.Fatal("truncated grammar admitted")
		}
	}
}

type countingReader struct{ n int }

func (r *countingReader) Read(b []byte) (int, error) {
	for i := range b {
		b[i] = ' '
	}
	r.n += len(b)
	return len(b), nil
}

type privateErrorReader struct{}

func (privateErrorReader) Read([]byte) (int, error) {
	return 0, errors.New("private input must not escape")
}

func TestKeyRingStreamErrors(t *testing.T) {
	r := &countingReader{}
	if ring, err := ReadKeyRing(r); ring != nil || err != ErrKeyRing || r.n != MaxKeyRingBytes+1 {
		t.Fatal("unbounded stream read")
	}
	if ring, err := ReadKeyRing(privateErrorReader{}); ring != nil || err != ErrKeyRing {
		t.Fatal("reader error not redacted")
	}
	if ring, err := ReadKeyRing(nil); ring != nil || err != ErrKeyRing {
		t.Fatal("nil reader admitted")
	}
	for _, ring := range []*KeyRing{nil, {}} {
		if b, err := ring.Encode(); b != nil || err != ErrKeyRing {
			t.Fatal("empty ring encoded")
		}
	}
}

func TestSurrogateLexicalBoundary(t *testing.T) {
	for _, text := range []string{`"\ud800\udc00"`, `"\uDBFF\uDFFF"`, `"\\ud800"`, `"\""`, `"\u0061"`} {
		if !pairedSurrogates([]byte(text)) {
			t.Fatal("paired/escaped unit rejected")
		}
	}
	for _, text := range []string{`"\ud800"`, `"\udc00"`, `"\ud800\\udc00"`, `"\ud800\ud800"`, `"\u12"`, `"\uZZZZ"`, `"\`} {
		if pairedSurrogates([]byte(text)) {
			t.Fatal("invalid surrogate unit admitted")
		}
	}
}

func FuzzKeyRing(f *testing.F) {
	for _, seed := range []string{fixtureRing(fixtureEntry(48, 0)), fixtureRing(fixtureEntry(64, 32), fixtureEntry(48, 0)), "{}", `{"keys":[[[[[]]]]]}`, `{"format":"\ud800"}`} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		ring, err := ParseKeyRing(raw)
		if err != nil {
			if ring != nil || err != ErrKeyRing {
				t.Fatal("partial result or variable error")
			}
			return
		}
		if len(raw) > MaxKeyRingBytes {
			t.Fatal("oversized input admitted")
		}
		encoded, err := ring.Encode()
		if err != nil || len(encoded) > MaxKeyRingBytes {
			t.Fatal("canonical encoding failed")
		}
		again, err := ReadKeyRing(bytes.NewReader(encoded))
		if err != nil {
			t.Fatal("canonical reparse failed")
		}
		stable, err := again.Encode()
		if err != nil || !bytes.Equal(stable, encoded) {
			t.Fatal("non-idempotent encoding")
		}
	})
}
