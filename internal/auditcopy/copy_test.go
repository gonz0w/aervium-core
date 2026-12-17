// SPDX-License-Identifier: BSD-3-Clause
package auditcopy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"strings"
	"testing"

	"github.com/gonz0w/aervium-core/internal/durableaudit"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

const goldenName = "audit-v1-00000000000000000001-00000000000000000003-0123456789abcdef0123456789abcdef.jsonl"

func vectors(t *testing.T) (statecontrol.Binding, []string) {
	t.Helper()
	raw, err := os.ReadFile("../../docs/milestones/M2-bootstrap-control-plane/audit-record-vectors-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Vectors []struct {
			Line string `json:"record_ascii"`
		}
	}
	if json.Unmarshal(raw, &v) != nil || len(v.Vectors) < 4 {
		t.Fatal("missing v1 vectors")
	}
	var b statecontrol.Binding
	for i := range b.Environment {
		b.Environment[i] = 0x11
	}
	copy(b.Account[:], "000000000001")
	return b, []string{v.Vectors[0].Line, v.Vectors[1].Line, v.Vectors[2].Line, v.Vectors[3].Line}
}

func reject(t *testing.T, binding statecontrol.Binding, copies ...Copy) {
	t.Helper()
	if got, err := Inspect(binding, copies...); err != durableaudit.ErrAudit || got != (Summary{}) {
		t.Fatalf("expected rejection without partial counts, got %v %v", got, err)
	}
}

func TestCompleteAndOverlappingRetries(t *testing.T) {
	b, lines := vectors(t)
	// All four events share a request ID, including the attempt/result pair.
	original := Copy{goldenName, []byte(strings.Join(lines[:3], ""))}
	retry := Copy{filename(1, 3, [16]byte{1}), bytes.Clone(original.Data)}
	overlap := Copy{filename(2, 4, [16]byte{2}), []byte(strings.Join(lines[1:], ""))}
	for _, tc := range []struct {
		copies []Copy
		want   Summary
	}{
		{[]Copy{original}, Summary{3, 0}},
		{[]Copy{original, retry}, Summary{3, 3}},
		{[]Copy{original, overlap}, Summary{4, 2}},
		{[]Copy{overlap, original}, Summary{4, 2}},
		{[]Copy{original, {filename(4, 4, [16]byte{3}), []byte(lines[3])}}, Summary{4, 0}},
	} {
		if got, err := Inspect(b, tc.copies...); err != nil || got != tc.want {
			t.Fatalf("got %v %v, want %v", got, err, tc.want)
		}
	}
	reject(t, b)
	reject(t, b, original, retry, overlap)
	if fmt.Sprintf("%v %#v", original, original) != "[audit copy redacted] [audit copy redacted]" {
		t.Fatal("copy formatting exposed evidence")
	}
}

func TestConflictingRetries(t *testing.T) {
	b, lines := vectors(t)
	original := Copy{goldenName, []byte(strings.Join(lines[:3], ""))}
	for _, changed := range []string{
		strings.Replace(lines[2], `"latency_us":"43"`, `"latency_us":"44"`, 1),
		strings.Replace(lines[2], strings.Repeat("5", 32), strings.Repeat("9", 32), 1),
	} {
		retry := Copy{filename(1, 3, [16]byte{1}), []byte(lines[0] + lines[1] + changed)}
		if _, err := Inspect(b, retry); err != nil {
			t.Fatal("conflict fixture must pass alone")
		}
		reject(t, b, original, retry)
		reject(t, b, retry, original)
	}
	moved := strings.Replace(lines[0], `"sequence":"1"`, `"sequence":"4"`, 1)
	reject(t, b, original, Copy{filename(4, 4, [16]byte{2}), []byte(moved)})
}

func TestRejectInvalidNames(t *testing.T) {
	b, lines := vectors(t)
	body := []byte(strings.Join(lines[:3], ""))
	for _, name := range []string{
		"../" + goldenName, goldenName + "\n", goldenName[1:], strings.Replace(goldenName, "audit-v1", "audit-v2", 1),
		strings.Replace(goldenName, "-0", "-+", 1), strings.Replace(goldenName, "abcdef", "ABCDEF", 1),
		strings.Replace(goldenName, "abcdef", "abcdeg", 1), strings.Replace(goldenName, ".jsonl", ".jsonx", 1),
		strings.Replace(goldenName, "00000000000000000003", "18446744073709551616", 1),
		filename(1, 3, [16]byte{}), filename(0, 3, [16]byte{1}), filename(3, 1, [16]byte{1}),
		filename(2, 4, [16]byte{1}), filename(1, 2, [16]byte{1}), filename(1, 4, [16]byte{1}),
	} {
		reject(t, b, Copy{name, body})
	}
}

func TestIncompleteOrInvalidBody(t *testing.T) {
	b, lines := vectors(t)
	body := strings.Join(lines[:3], "")
	original := Copy{goldenName, []byte(body)}
	for _, data := range []string{
		"", lines[0], lines[0] + lines[1], body[:len(body)-1], body + "\n", body + lines[3],
		" " + body, strings.Replace(body, "\n", "\r\n", 1), strings.Repeat("x", durableaudit.MaxRecordBytes) + "\n",
		strings.Repeat("x", statecontrol.MaxExportBytes+1),
		lines[0] + lines[2] + lines[1], lines[0] + lines[1] + lines[3],
		strings.Replace(body, strings.Repeat("4", 32), strings.Repeat("2", 32), 1),
		strings.Replace(body, "000000000001", "000000000002", 1),
		strings.Replace(body, "1791820800", "1791820801", 1),
		lines[0] + lines[1] + strings.Replace(lines[2], strings.Repeat("3", 32), strings.Repeat("8", 32), 1),
	} {
		bad := Copy{goldenName, []byte(data)}
		reject(t, b, bad)
		reject(t, b, original, bad)
	}
	reject(t, b, Copy{filename(1, 2, [16]byte{1}), []byte(lines[0] + lines[1])})
	wrong := b
	wrong.Environment[0]++
	reject(t, wrong, original)
	wrong = b
	wrong.Account[11]++
	reject(t, wrong, original)
}

func TestPrepareBoundsAndOwnership(t *testing.T) {
	b, lines := vectors(t)
	r, err := durableaudit.Parse([]byte(lines[0]))
	if err != nil {
		t.Fatal(err)
	}
	batch := statecontrol.ExportBatch{Binding: b, ExportedThrough: math.MaxUint64 - 64, LastSequence: math.MaxUint64}
	suffix := [16]byte{1}
	if _, err := Prepare(batch, suffix); err == nil {
		t.Fatal("empty batch")
	}
	for i := 1; i <= 64; i++ {
		r.Sequence = batch.ExportedThrough + uint64(i)
		r.EventID[0] = byte(i)
		line, err := durableaudit.Encode(r)
		if err != nil {
			t.Fatal(err)
		}
		batch.Rows = append(batch.Rows, durableaudit.EventRow{Binding: r.Binding, Sequence: r.Sequence, EventID: r.EventID, Contract: 1, Canonical: line, RecordBytes: uint32(len(line))})
	}
	prefix := batch
	prefix.Rows = prefix.Rows[:1]
	first, err := Prepare(prefix, suffix)
	if err != nil || first.Name != filename(batch.ExportedThrough+1, batch.ExportedThrough+1, suffix) {
		t.Fatal("file range used capture high water")
	}
	full, err := Prepare(batch, suffix)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Inspect(b, full, first); err != nil || got != (Summary{64, 1}) {
		t.Fatal("maximum range")
	}
	r.Sequence = batch.ExportedThrough
	r.EventID[0] = 65
	extra, err := durableaudit.Encode(r)
	if err != nil {
		t.Fatal(err)
	}
	tooMany := Copy{filename(math.MaxUint64-64, math.MaxUint64, suffix), append(extra, full.Data...)}
	reject(t, b, tooMany)
	batch.Rows[0].Canonical[0] = 0
	if _, err := Prepare(batch, suffix); err == nil {
		t.Fatal("malformed batch")
	}
	if _, err := Inspect(b, full); err != nil {
		t.Fatal("aliased input")
	}
}
