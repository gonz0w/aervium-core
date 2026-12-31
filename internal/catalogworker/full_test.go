// SPDX-License-Identifier: BSD-3-Clause
package catalogworker

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/gonz0w/aervium-core/internal/catalogscope"
	"io"
	"os"
	"testing"
	"time"
)

// No process/driver/credentials: independent standard JSON and synchronous fake
// Owner exercise the actual complete fixed command/session grammar.
func fullPureLine(t *testing.T, v any) []byte {
	t.Helper()
	b, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return append(b, '\n')
}
func fullPureTranscript(t *testing.T) []byte {
	b := fullPureLine(t, map[string]any{"kind": "ready", "backend_pid": 4321, "profile": 2})
	for i := 0; i < 36; i++ {
		q, ok := catalogscope.FullQuerySpec(i, false)
		if !ok {
			t.Fatal(i)
		}
		names := make([]string, len(q.Columns))
		for j, c := range q.Columns {
			names[j] = c.Name
		}
		b = append(b, fullPureLine(t, map[string]any{"kind": "columns", "columns": names})...)
		b = append(b, []byte("{\"kind\":\"end\"}\n")...)
	}
	return append(b, []byte("{\"kind\":\"closed\"}\n")...)
}
func TestFullQualificationPureSession(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	owner := newFullPureOwner(t, fullPureTranscript(t))
	s, e := NewFull(ctx, owner)
	if e != nil {
		t.Fatal(e)
	}
	var want []byte
	for i := 0; i < 36; i++ {
		q, _ := catalogscope.FullQuerySpec(i, false)
		rows, e := s.Query(ctx, q.SQL)
		if e != nil || rows.Next() || rows.Close() != nil {
			t.Fatalf("query %d %v", i, e)
		}
		b, _ := FullCommand(i)
		want = append(want, b...)
	}
	want = append(want, 'C')
	if s.Close() != nil || !owner.graceful || owner.finishes != 1 || !bytes.Equal(want, owner.commands) {
		t.Fatal("original complete sequence/joins")
	}
	if s.Close() != nil || owner.finishes != 1 {
		t.Fatal("close replay")
	}
}
func TestFullQualificationPureArrivalAndProfile(t *testing.T) {
	var a FullArrival
	if _, e := a.Observe([]byte("{\"backend_pid\":4321,\"kind\":\"ready\"}\n")); e == nil {
		t.Fatal("legacy ready admitted")
	}
	a = FullArrival{}
	data := fullPureTranscript(t)
	lines := bytes.SplitAfter(data, []byte{'\n'})
	if _, e := a.Observe(lines[0]); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 36; i++ {
		command, _ := FullCommand(i)
		if len(command) != 2 || command[0] != 'Q' || int(command[1]) != i || a.CommitFull(command) != nil {
			t.Fatal("fixed index", i)
		}
		if _, e := a.Observe(lines[1+2*i]); e != nil {
			t.Fatal(i, e)
		}
		if _, e := a.Observe(lines[2+2*i]); e != nil {
			t.Fatal(i, e)
		}
	}
	if a.CommitFull([]byte{'C'}) != nil {
		t.Fatal("close")
	}
	if _, e := a.Observe(lines[73]); e != nil || a.EOF() != nil || !a.Complete() {
		t.Fatal("final EOF", e)
	}
	if _, e := a.Observe([]byte("x")); e == nil || a.Complete() {
		t.Fatal("trailing bytes")
	}
	for _, i := range []int{-1, 37} {
		if _, ok := FullCommand(i); ok {
			t.Fatal("foreign query")
		}
	}
	a = FullArrival{}
	if _, e := a.Observe(append(lines[0], lines[1]...)); e == nil {
		t.Fatal("prefetch before command")
	}
	a = FullArrival{bytes: FullOutputBytes}
	if _, e := a.Observe([]byte("x")); e == nil {
		t.Fatal("byte budget")
	}
}
func TestFullQualificationPureRowShapeAndFailure(t *testing.T) {
	q, _ := catalogscope.FullQuerySpec(12, false)
	cells := make([]any, len(q.Columns))
	for i, c := range q.Columns {
		switch c.OID {
		case 25:
			cells[i] = "x"
		case 16:
			cells[i] = false
		case 20:
			cells[i] = int64(-1)
		}
	}
	if _, e := parseFull(fullPureLine(t, map[string]any{"kind": "row", "cells": cells}), 12); e != nil {
		t.Fatal(e)
	}
	for i, c := range q.Columns {
		if c.OID == 20 {
			cells[i] = "-1"
			break
		}
	}
	if _, e := parseFull(fullPureLine(t, map[string]any{"kind": "row", "cells": cells}), 12); e == nil {
		t.Fatal("numeric string")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	owner := newFullPureOwner(t, fullPureTranscript(t))
	owner.shortWrite = true
	s, e := NewFull(ctx, owner)
	if e != nil {
		t.Fatal(e)
	}
	first, _ := catalogscope.FullQuerySpec(0, false)
	if _, e = s.Query(ctx, first.SQL); e == nil {
		t.Fatal("short Q write")
	}
	if s.Close() == nil || owner.graceful || owner.finishes != 1 {
		t.Fatal("failed original retained")
	}
	cancel()
}

func TestFullQualificationPureCompletePublicProjection(t *testing.T) {
	// Checked-in invented PUBLIC catalog records, not a native expected profile.
	// Pass every record through actual framed Session and full semantic collector.
	b, e := os.ReadFile("../databaseworker/testdata/catalog-invented-public.json")
	if e != nil {
		t.Fatal(e)
	}
	var fixture struct {
		Notice     string          `json:"notice"`
		Descriptor json.RawMessage `json:"descriptor"`
		Rows       [][][]any       `json:"rows"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if dec.Decode(&fixture) != nil || fixture.Notice != "INVENTED PUBLIC SOURCE METADATA; NOT A NATIVE PROFILE OR AUTHORITY" || len(fixture.Rows) != 36 {
		t.Fatal("public fixture")
	}
	data := fullPureLine(t, map[string]any{"kind": "ready", "backend_pid": 4321, "profile": 2})
	for i, rows := range fixture.Rows {
		q, _ := catalogscope.FullQuerySpec(i, false)
		names := make([]string, len(q.Columns))
		for j, c := range q.Columns {
			names[j] = c.Name
		}
		data = append(data, fullPureLine(t, map[string]any{"kind": "columns", "columns": names})...)
		for _, row := range rows {
			data = append(data, fullPureLine(t, map[string]any{"kind": "row", "cells": row})...)
		}
		data = append(data, []byte("{\"kind\":\"end\"}\n")...)
	}
	data = append(data, []byte("{\"kind\":\"closed\"}\n")...)
	ctx, cancel := context.WithTimeout(context.Background(), 4900*time.Millisecond)
	defer cancel()
	owner := newFullPureOwner(t, data)
	session, e := NewFull(ctx, owner)
	if e != nil {
		t.Fatal(e)
	}
	result, e := catalogscope.CollectFull(ctx, "aervium_runtime", session)
	if e != nil {
		t.Fatal("actual full semantic/transport path", e, session.state.query, session.state.err)
	}
	var expected bytes.Buffer
	if json.Compact(&expected, fixture.Descriptor) != nil {
		t.Fatal("descriptor")
	}
	if !bytes.Equal(result.Bytes, append(expected.Bytes(), '\n')) || !owner.graceful || owner.finishes != 1 {
		t.Fatal("semantic/source mismatch or missing cleanup")
	}
}

// The original arrival fence cannot receive a future query before its command.
// This synchronous fake enforces that same scheduling boundary without pipes.
type fullPureOwner struct {
	fakeOwner
	stages [][]byte
	stage  int
}

func newFullPureOwner(t *testing.T, data []byte) *fullPureOwner {
	t.Helper()
	lines := bytes.SplitAfter(data, []byte{'\n'})
	o := &fullPureOwner{}
	o.data = append([]byte(nil), lines[0]...)
	var segment []byte
	for _, line := range lines[1:] {
		segment = append(segment, line...)
		if bytes.Equal(line, []byte("{\"kind\":\"end\"}\n")) {
			o.stages = append(o.stages, segment)
			segment = nil
		}
	}
	o.stages = append(o.stages, segment)
	if len(o.stages) != 37 {
		t.Fatal("public stream segments")
	}
	return o
}
func (o *fullPureOwner) Write(ctx context.Context, b []byte) (int, error) {
	n, e := o.fakeOwner.Write(ctx, b)
	if n != len(b) || e != nil {
		return n, e
	}
	want, ok := FullCommand(o.stage)
	if !ok || !bytes.Equal(want, b) || len(o.data) != 0 {
		return 0, io.ErrShortWrite
	}
	o.data = o.stages[o.stage]
	o.stage++
	return n, nil
}

// Keep an adjacent nullable column on either side of the proposed C01 field.
func TestFullQualificationPureAttributeWorkerCell(t *testing.T) {
	q := catalogscope.QuerySpec{Columns: []catalogscope.ColumnSpec{
		{Name: "before", OID: 16, MaxBytes: 1, Nullable: true},
		{Name: "version_option", OID: 25, MaxBytes: 30},
		{Name: "after", OID: 16, MaxBytes: 1, Nullable: true},
	}}
	for _, value := range []string{"pg_attver=1", "pg_attver=18446744073709551615",
		"pg_attver=18446744073709551616", "t"} {
		got, ok := fullCells([]any{nil, value, true}, q, false)
		if !ok || len(got) != 3 || got[0] != nil || got[1] != value || got[2] != true {
			t.Fatal("bounded text or adjacent cell changed")
		}
	}
	for _, value := range []any{nil, true, false, json.Number("1"), "pg_attver=1\n",
		"pg_attver=１", "pg_attver=100000000000000000000"} {
		if got, ok := fullCells([]any{true, value, nil}, q, false); ok || got != nil {
			t.Fatal("returned an invalid or partial row")
		}
	}
	q.Columns[1].Nullable = true
	got, ok := fullCells([]any{true, nil, false}, q, false)
	if !ok || len(got) != 3 || got[0] != true || got[1] != nil || got[2] != false {
		t.Fatal("nullable control changed the row")
	}
}
