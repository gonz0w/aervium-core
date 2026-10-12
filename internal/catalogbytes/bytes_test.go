// SPDX-License-Identifier: BSD-3-Clause

package catalogbytes

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"strings"
	"sync"
	"testing"
)

func testLimits() Limits {
	return Limits{Bytes: 4096, Depth: 16, Nodes: 512, Container: 64, String: 1024}
}

func independent(t *testing.T, value any) []byte {
	t.Helper()
	var out bytes.Buffer
	e := json.NewEncoder(&out)
	e.SetEscapeHTML(false)
	if err := e.Encode(value); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestCanonicalGoldenAndIndependentEncoder(t *testing.T) {
	controls := make([]byte, 128)
	for i := range controls {
		controls[i] = byte(i)
	}
	cases := []struct {
		value any
		want  string
	}{
		{nil, "null\n"}, {false, "false\n"}, {true, "true\n"},
		{int64(0), "0\n"}, {int64(math.MinInt64), "-9223372036854775808\n"},
		{int64(math.MaxInt64), "9223372036854775807\n"},
		{"<>&/\"\\\x00\x0b\x1f\b\t\n\f\r\x7f", "\"<>&/\\\"\\\\\\u0000\\u000b\\u001f\\b\\t\\n\\f\\r\x7f\"\n"},
		{[]any{}, "[]\n"}, {map[string]any{}, "{}\n"},
		{map[string]any{"z": []any{int64(2), int64(1)}, "a": nil}, "{\"a\":null,\"z\":[2,1]}\n"},
		{map[string]any{"a": "", "A": []any{nil, false}, "0": map[string]any{}}, "{\"0\":{},\"A\":[null,false],\"a\":\"\"}\n"},
	}
	for _, tc := range cases {
		got, err := Encode(tc.value, testLimits())
		if err != nil || string(got) != tc.want {
			t.Fatalf("golden mismatch: %q / %v", got, err)
		}
		if !bytes.Equal(got, independent(t, tc.value)) || Validate(got, testLimits()) != nil {
			t.Fatal("independent encoding or canonical validation mismatch")
		}
	}
	got, err := Encode(string(controls), testLimits())
	if err != nil || !bytes.Equal(got, independent(t, string(controls))) || Validate(got, testLimits()) != nil {
		t.Fatal("all ASCII control/ordinary bytes must agree with the independent encoder")
	}
}

func TestCanonicalCorruptionAndRedactedErrors(t *testing.T) {
	cases := []string{
		"", "null", "null\n\n", " null\n", "null \n", "null\r\n", "null\nfalse\n", "\ufeffnull\n",
		"-0\n", "01\n", "+1\n", "1.0\n", "1e0\n", "9223372036854775808\n", "-9223372036854775809\n",
		"NaN\n", "Infinity\n", "{", "[", "[1,]\n", "{\"a\":}\n", "}\n", "[true\n",
		"{\"b\":1,\"a\":2}\n", "{\"a\":1,\"a\":2}\n", "{\"a\":1,\"\\u0061\":2}\n",
		"{\"a\":{\"x\":1,\"x\":2}}\n", "{\"a\": 1}\n", "[1, 2]\n",
		"\"\\u0041\"\n", "\"\\/\"\n", "\"\\u000B\"\n", "\"\\u000a\"\n", "\"\\u007f\"\n",
		"\"\\ud800\"\n", "\"\\ud800\\udc00\"\n", "\"\\u0080\"\n", "\"é\"\n", "{\"é\":0}\n",
		"\"\xff\"\n", "\"\x00\"\n", "{\"CANARY-invalid-secret\":unclosed}\n",
	}
	for _, input := range cases {
		if err := Validate([]byte(input), testLimits()); err != ErrFormat {
			t.Fatalf("corruption accepted or wrong classification: %q / %v", input, err)
		}
		if digest, err := Digest([]byte(input), testLimits()); err != ErrFormat || digest != [32]byte{} {
			t.Fatal("invalid bytes produced a digest or input-bearing error")
		}
	}
	if strings.Contains(ErrFormat.Error(), "CANARY") || strings.Contains(ErrLimit.Error(), "CANARY") {
		t.Fatal("redacted errors must not include input")
	}
}

func TestUnsupportedValuesDoNotProducePartialBytes(t *testing.T) {
	var nilArray []any
	var nilObject map[string]any
	cycle := map[string]any{}
	cycle["cycle"] = cycle
	for _, value := range []any{int(1), float64(1), json.Number("1"), []byte("CANARY"), struct{ Text string }{"CANARY"}, nilArray, nilObject, "\x80", "é", map[string]any{"é": nil}, []any{nil, func() {}}, cycle} {
		got, err := Encode(value, testLimits())
		if got != nil || (err != ErrFormat && err != ErrLimit) || strings.Contains(err.Error(), "CANARY") {
			t.Fatal("unsupported/cyclic value must reject with no partial bytes or details")
		}
	}
}

func TestExactStructuralLimits(t *testing.T) {
	value := map[string]any{"a": []any{"xy", int64(0)}}
	encoded := []byte("{\"a\":[\"xy\",0]}\n")
	exact := Limits{Bytes: len(encoded), Depth: 3, Nodes: 5, Container: 2, String: 2}
	got, err := Encode(value, exact)
	if err != nil || !bytes.Equal(got, encoded) || Validate(encoded, exact) != nil {
		t.Fatal("exact inclusive budgets must pass")
	}
	for _, limits := range []Limits{
		{len(encoded) - 1, 3, 5, 2, 2}, {len(encoded), 2, 5, 2, 2},
		{len(encoded), 3, 4, 2, 2}, {len(encoded), 3, 5, 1, 2}, {len(encoded), 3, 5, 2, 1},
	} {
		if got, err := Encode(value, limits); got != nil || err != ErrLimit {
			t.Fatal("one-under structural cap must reject encoding")
		}
		if err := Validate(encoded, limits); err != ErrLimit {
			t.Fatal("one-under structural cap must reject decoding")
		}
	}
	// Expansion and the final LF count against Bytes, independently of String.
	if got, err := Encode("\x00", Limits{Bytes: 8, Depth: 1, Nodes: 1, Container: 1, String: 1}); got != nil || err != ErrLimit {
		t.Fatal("escaped field plus LF may not exceed output budget")
	}
	if got, err := Encode("\x00", Limits{Bytes: 9, Depth: 1, Nodes: 1, Container: 1, String: 1}); err != nil || string(got) != "\"\\u0000\"\n" {
		t.Fatal("exact escaped output budget must pass")
	}
	// Keys count as nodes/strings even in an otherwise small object.
	if err := Validate([]byte("{\"ab\":0}\n"), Limits{Bytes: 10, Depth: 2, Nodes: 3, Container: 1, String: 1}); err != ErrLimit {
		t.Fatal("object key bytes must be capped")
	}
	if err := Validate([]byte("{\"a\":0,\"b\":0}\n"), Limits{Bytes: 20, Depth: 2, Nodes: 5, Container: 1, String: 1}); err != ErrLimit {
		t.Fatal("object key cardinality must be capped")
	}
}

func TestInvalidLimitsAndRecursionCeiling(t *testing.T) {
	for _, limits := range []Limits{{}, {-1, 1, 1, 1, 1}, {10, 0, 1, 1, 1}, {10, 65, 1, 1, 1}, {10, 1, 0, 1, 1}, {10, 1, 1, 0, 1}, {10, 1, 1, 1, 0}} {
		if got, err := Encode(nil, limits); got != nil || err != ErrLimit || Validate([]byte("null\n"), limits) != ErrLimit {
			t.Fatal("invalid budgets must reject")
		}
	}
	value := any(nil)
	for range 63 {
		value = []any{value}
	}
	limits := Limits{Bytes: 256, Depth: 64, Nodes: 64, Container: 1, String: 1}
	encoded, err := Encode(value, limits)
	if err != nil || Validate(encoded, limits) != nil {
		t.Fatal("depth 64 must pass within budgets")
	}
	if got, err := Encode([]any{value}, limits); got != nil || err != ErrLimit {
		t.Fatal("depth 65 must reject without stack overflow")
	}
	if err := Validate(append(append([]byte{'['}, encoded[:len(encoded)-1]...), ']', '\n'), limits); err != ErrLimit {
		t.Fatal("decoding depth 65 must reject")
	}
}

func TestDigestExactBytesAndSemanticOrder(t *testing.T) {
	golden := []byte("{\"a\":null,\"z\":[2,1]}\n")
	digest, err := Digest(golden, testLimits())
	if err != nil || digest != sha256.Sum256(golden) {
		t.Fatal("digest must cover exact canonical bytes including LF")
	}
	if hex.EncodeToString(digest[:]) != "e6b745005ad047f9c60fadf3f161e6effd4c131d04b3a6257531d4a1893fe7b0" {
		t.Fatal("independently generated digest changed")
	}
	variants := []any{map[string]any{"a": nil, "z": []any{int64(1), int64(2)}}, map[string]any{"a": "", "z": []any{int64(2), int64(1)}}, map[string]any{"a": []any{}, "z": []any{int64(2), int64(1)}}}
	for _, value := range variants {
		encoded, err := Encode(value, testLimits())
		if err != nil {
			t.Fatal(err)
		}
		changed, err := Digest(encoded, testLimits())
		if err != nil || changed == digest {
			t.Fatal("ordered arrays/null/empty semantics must not collapse")
		}
	}
	// The grammar accepts generic null; callers must still reject a null baseline.
	if err := Validate([]byte("null\n"), testLimits()); err != nil {
		t.Fatal("scalar grammar must not pretend to be descriptor admission")
	}
}

func TestDetachedOutputAndConcurrentCalls(t *testing.T) {
	array := []any{int64(1)}
	object := map[string]any{"a": array}
	first, err := Encode(object, testLimits())
	if err != nil {
		t.Fatal(err)
	}
	array[0] = int64(2)
	object["b"] = false
	if string(first) != "{\"a\":[1]}\n" {
		t.Fatal("returned bytes retained an input alias")
	}
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			out, err := Encode(object, testLimits())
			if err != nil || Validate(out, testLimits()) != nil {
				t.Error("concurrent calls must have independent budgets/output")
			}
			if len(out) > 0 {
				out[0] = 'x'
			}
		})
	}
	wg.Wait()
	if string(first) != "{\"a\":[1]}\n" {
		t.Fatal("independent calls/output mutation affected prior bytes")
	}
}

func FuzzCanonicalBytes(f *testing.F) {
	for _, seed := range []string{"null\n", "{}\n", "[]\n", "{\"a\":[1,null,true,\"<>&\"]}\n", "\"\\u0000\"\n", "{\"a\":0,\"a\":1}\n", "-0\n", "\"\\ud800\"\n"} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, input []byte) {
		limits := testLimits()
		err := Validate(input, limits)
		digest, digestErr := Digest(input, limits)
		if err != nil {
			if err != ErrFormat && err != ErrLimit || digestErr != err || digest != [32]byte{} {
				t.Fatal("rejection must be redacted and produce no digest")
			}
			return
		}
		if digestErr != nil || digest != sha256.Sum256(input) {
			t.Fatal("validated digest must bind exact bytes")
		}
		d := json.NewDecoder(bytes.NewReader(input))
		d.UseNumber()
		var value any
		if d.Decode(&value) != nil || !bytes.Equal(input, independent(t, value)) {
			t.Fatal("accepted encoding disagrees with independent standard-library encoder")
		}
	})
}
