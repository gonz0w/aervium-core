// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"math"
	"strconv"
	"testing"

	"github.com/gonz0w/aervium-core/internal/durableaudit"
)

type exportPureSession struct {
	*fakeSession
	events               []durableaudit.EventRow
	exported             uint64
	badCounters, badRows bool
	updateTag            string
}

func (f *exportPureSession) last() uint64 {
	if len(f.events) == 0 {
		return f.exported
	}
	return f.events[len(f.events)-1].Sequence
}
func (f *exportPureSession) pending() (uint64, uint64) {
	var n, size uint64
	for _, r := range f.events {
		if r.Sequence > f.exported {
			n++
			size += uint64(r.RecordBytes)
		}
	}
	return n, size
}
func (f *exportPureSession) args(sql string, args []any, want int) {
	f.t.Helper()
	maximum := 0
	for _, p := range placeholders.FindAllStringSubmatch(sql, -1) {
		n, _ := strconv.Atoi(p[1])
		if n > maximum {
			maximum = n
		}
	}
	if maximum != want || len(args) != want {
		f.t.Fatal("fixed export placeholders/argument count")
	}
	for i, b := range [][]byte{f.binding.Environment[:], f.binding.Account[:]} {
		v, ok := args[i].([]byte)
		if !ok || !bytes.Equal(v, b) {
			f.t.Fatal("fixed export context")
		}
	}
}
func (f *exportPureSession) query(ctx context.Context, q querySpec, args ...any) ([][][]byte, error) {
	if q.sql != qExportRows.sql && q.sql != qExportPending.sql && q.sql != qAuditState.sql {
		return f.fakeSession.query(ctx, q, args...)
	}
	f.calls = append(f.calls, q.sql)
	if f.hook != nil {
		f.hook(q.sql)
	}
	if q.sql == qAuditState.sql {
		if len(args) != 0 {
			f.t.Fatal("singleton selectors")
		}
		n, size := f.pending()
		if f.badCounters {
			n++
		}
		return [][][]byte{pureRow(string(byteaText(f.binding.Environment[:])), string(byteaText(f.binding.Account[:])), "1", string(generation(f.last())), string(generation(f.exported)), strconv.FormatUint(n, 10), strconv.FormatUint(size, 10))}, f.errors[q.sql]
	}
	want := 3
	if q.sql == qExportRows.sql {
		want = 4
	}
	f.args(q.sql, args, want)
	old := binary.BigEndian.Uint64(args[2].([]byte))
	if len(args[2].([]byte)) != 8 {
		f.t.Fatal("unsigned width")
	}
	if q.sql == qExportPending.sql {
		var n, size, first, last uint64
		for _, r := range f.events {
			if r.Sequence > old {
				if n == 0 {
					first = r.Sequence
				}
				last = r.Sequence
				n++
				size += uint64(r.RecordBytes)
			}
		}
		return [][][]byte{pureRow(strconv.FormatUint(n, 10), strconv.FormatUint(size, 10), string(generation(first)), string(generation(last)))}, f.errors[q.sql]
	}
	last := binary.BigEndian.Uint64(args[3].([]byte))
	var rows [][][]byte
	for _, r := range f.events {
		if r.Sequence > old && r.Sequence <= last && len(rows) < 64 {
			seq := r.Sequence
			if f.badRows {
				seq++
			}
			rows = append(rows, pureRow(string(byteaText(f.binding.Environment[:])), string(byteaText(f.binding.Account[:])), string(generation(seq)), string(byteaText(r.EventID[:])), "1", string(byteaText(r.Canonical)), strconv.Itoa(len(r.Canonical))))
		}
	}
	return rows, f.errors[q.sql]
}
func (f *exportPureSession) exec(ctx context.Context, sql string, args ...any) (string, error) {
	if sql != exportCheckpointSQL {
		return f.fakeSession.exec(ctx, sql, args...)
	}
	f.args(sql, args, 9)
	f.calls = append(f.calls, sql)
	n, size := f.pending()
	through := binary.BigEndian.Uint64(args[2].([]byte))
	old := binary.BigEndian.Uint64(args[5].([]byte))
	last := binary.BigEndian.Uint64(args[6].([]byte))
	var count, copied uint64
	for _, r := range f.events {
		if r.Sequence > old && r.Sequence <= through {
			count++
			copied += uint64(r.RecordBytes)
		}
	}
	if old != f.exported || last != f.last() || args[7].(int32) != int32(n) || args[8].(int64) != int64(size) || args[3].(int32) != int32(n-count) || args[4].(int64) != int64(size-copied) {
		f.t.Fatal("checkpoint exact suffix subtraction or binding")
	}
	if f.hook != nil {
		f.hook(sql)
	}
	if f.updateTag != "" {
		return f.updateTag, f.errors[sql]
	}
	if f.errors[sql] != nil {
		return "", f.errors[sql]
	}
	f.exported = through
	return "UPDATE 1", nil
}
func exportPureRows(t *testing.T, b Binding, n int) []durableaudit.EventRow {
	t.Helper()
	var rows []durableaudit.EventRow
	for i := 1; i <= n; i++ {
		r := durableaudit.Record{Binding: durableaudit.Binding{Environment: b.Environment, Account: string(b.Account[:])}, Sequence: uint64(i), EventID: [16]byte{byte(i)}, RequestID: [16]byte{1}, Time: durableaudit.UTC{Seconds: 1}, Service: "sts", Action: "GetCallerIdentity", Result: "error", Code: "SignatureDoesNotMatch", Phase: "result"}
		canonical, e := durableaudit.Encode(r)
		if e != nil {
			t.Fatal(e)
		}
		rows = append(rows, durableaudit.EventRow{Binding: r.Binding, Sequence: r.Sequence, EventID: r.EventID, Contract: 1, Canonical: canonical, RecordBytes: uint32(len(canonical))})
	}
	return rows
}
func exportPureFixture(t *testing.T, n int) (*ExportControl, *exportPureSession, context.CancelFunc) {
	c, f, cancel := pureFixture(t, false)
	t.Cleanup(cancel)
	s := &exportPureSession{fakeSession: f, events: exportPureRows(t, c.binding, n)}
	c.session = s
	x := newExporter(c)
	t.Cleanup(func() { c.release() })
	return x, s, cancel
}
func TestExportPureCaptureCommitBeforeFileAndCheckpointSuffix(t *testing.T) {
	x, f, _ := exportPureFixture(t, 2)
	batch, out, e := x.CaptureExport()
	if e != nil || out.Commit != Committed || len(batch.Rows) != 2 || f.state != 'I' || f.exported != 0 {
		t.Fatal("capture read transaction not complete")
	}
	// Caller mutation cannot change the child's retained selection.
	batch.Rows[0].Canonical[0] = '!'
	f.events = append(f.events, exportPureRows(t, f.binding, 3)[2])
	out, e = x.CheckpointExport()
	if e != nil || out.Commit != Committed || f.exported != 2 {
		t.Fatal("checkpoint suffix")
	}
	n, _ := f.pending()
	if n != 1 {
		t.Fatal("concurrent appended suffix erased")
	}
	before := len(f.calls)
	if _, e = x.CheckpointExport(); e == nil || len(f.calls) != before {
		t.Fatal("checkpoint replay reached SQL")
	}
}
func TestExportPureFailedCaptureAndChangedPrefixRefuse(t *testing.T) {
	for _, mode := range []string{"counter", "gap", "foreign", "old-checkpoint", "changed-bytes", "update-tag"} {
		t.Run(mode, func(t *testing.T) {
			x, f, _ := exportPureFixture(t, 2)
			if mode == "counter" {
				f.badCounters = true
			}
			if mode == "gap" {
				f.badRows = true
			}
			if mode == "foreign" {
				f.rows[qAnchor.sql][0][0] = byteaText([]byte("foreign"))
			}
			_, _, e := x.CaptureExport()
			if mode == "counter" || mode == "gap" || mode == "foreign" {
				if e == nil {
					t.Fatal("invalid capture")
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			switch mode {
			case "old-checkpoint":
				f.exported = 1
			case "changed-bytes":
				f.events[0].Canonical = bytes.Clone(f.events[0].Canonical)
				f.events[0].Canonical[1] = '!'
			case "update-tag":
				f.updateTag = "UPDATE 0"
			}
			if _, e = x.CheckpointExport(); e == nil {
				t.Fatal("inconsistent checkpoint committed")
			}
		})
	}
}
func TestExportPureUnknownAndExpiredCommitAreTerminal(t *testing.T) {
	for _, mode := range []string{"unknown", "late", "rollback"} {
		t.Run(mode, func(t *testing.T) {
			x, f, cancel := exportPureFixture(t, 1)
			if _, _, e := x.CaptureExport(); e != nil {
				t.Fatal(e)
			}
			if mode == "unknown" {
				f.errors["COMMIT"] = errors.New("synthetic lost ack")
			}
			if mode == "late" {
				f.hook = func(sql string) {
					if sql == "COMMIT" {
						cancel()
					}
				}
			}
			if mode == "rollback" {
				f.updateTag = "UPDATE 0"
				f.errors["ROLLBACK"] = errors.New("synthetic unknown cleanup")
			}
			out, e := x.CheckpointExport()
			if e == nil {
				t.Fatal("uncertainty succeeded")
			}
			if mode == "unknown" && out.Commit != CommitUnknown || mode == "late" && out.Commit != Committed || mode == "rollback" && e != ErrCleanup {
				t.Fatal("outcome knowledge changed")
			}
			before := len(f.calls)
			if _, _, e = x.CaptureExport(); e == nil || len(f.calls) != before {
				t.Fatal("terminal exporter replay")
			}
		})
	}
}
func TestExportPureBatchPairBoundaryAndMaximumUnsigned(t *testing.T) {
	x, f, _ := exportPureFixture(t, 65)
	for i, phase := range []string{"attempt", "result"} {
		row := &f.events[63+i]
		r := durableaudit.Record{Binding: row.Binding, Sequence: row.Sequence, EventID: row.EventID, RequestID: [16]byte{7}, Time: durableaudit.UTC{Seconds: 1}, Service: "operator", Action: "Provision", Phase: phase, Result: "success"}
		if i == 0 {
			r.Result = "attempt"
		}
		canonical, e := durableaudit.Encode(r)
		if e != nil {
			t.Fatal(e)
		}
		row.Canonical = canonical
		row.RecordBytes = uint32(len(canonical))
	}
	b, _, e := x.CaptureExport()
	if e != nil || len(b.Rows) != 63 {
		t.Fatal("split successful pair")
	}
	if _, e = x.CheckpointExport(); e != nil {
		t.Fatal(e)
	}
	b, _, e = x.CaptureExport()
	if e != nil || len(b.Rows) != 2 {
		t.Fatal("pair not retained")
	}
	row := exportPureRows(t, f.binding, 1)[0]
	r, e := durableaudit.Parse(row.Canonical)
	if e != nil {
		t.Fatal(e)
	}
	r.Sequence = math.MaxUint64
	row.Sequence = r.Sequence
	row.Canonical, e = durableaudit.Encode(r)
	if e != nil {
		t.Fatal(e)
	}
	row.RecordBytes = uint32(len(row.Canonical))
	b = ExportBatch{Binding: f.binding, ExportedThrough: math.MaxUint64 - 1, LastSequence: math.MaxUint64, Rows: []durableaudit.EventRow{row}}
	if b.Validate() != nil {
		t.Fatal("full unsigned sequence narrowed")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if !NewExporter(ctx, nil, f.binding).state.c.failed {
		t.Fatal("cancelled constructor context admitted")
	}
}
