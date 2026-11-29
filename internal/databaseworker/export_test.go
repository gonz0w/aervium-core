// SPDX-License-Identifier: BSD-3-Clause
package databaseworker

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"testing"

	"github.com/gonz0w/aervium-core/internal/durableaudit"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

func exportProtocolFixture(t *testing.T, n int) statecontrol.ExportBatch {
	t.Helper()
	b := statecontrol.ExportBatch{Binding: statecontrol.Binding{Environment: [16]byte{1}}, LastSequence: uint64(n)}
	copy(b.Binding.Account[:], "000000000001")
	for i := 1; i <= n; i++ {
		r := durableaudit.Record{Binding: durableaudit.Binding{Environment: b.Binding.Environment, Account: string(b.Binding.Account[:])}, Sequence: uint64(i), EventID: [16]byte{byte(i)}, RequestID: [16]byte{1}, Time: durableaudit.UTC{Seconds: 1}, Service: "sts", Action: "GetCallerIdentity", Result: "error", Code: "SignatureDoesNotMatch", Phase: "result"}
		canonical, e := durableaudit.Encode(r)
		if e != nil {
			t.Fatal(e)
		}
		b.Rows = append(b.Rows, durableaudit.EventRow{Binding: r.Binding, Sequence: r.Sequence, EventID: r.EventID, Contract: 1, Canonical: canonical, RecordBytes: uint32(len(canonical))})
	}
	return b
}
func TestExportPureFixedRequestResultAndCanonicalBatch(t *testing.T) {
	b := exportProtocolFixture(t, 64)
	for _, a := range []ExportAction{CaptureExport, CheckpointExport} {
		q := ExportRequest{Action: a, Binding: b.Binding}
		var wire bytes.Buffer
		if WriteExportRequest(&wire, q) != nil {
			t.Fatal("write")
		}
		raw := wire.Bytes()
		if raw[0] != 'X' {
			t.Fatal("dispatcher")
		}
		actual, e := ReadExportRequest(bytes.NewReader(raw[1:]))
		if e != nil || actual != q {
			t.Fatal("requestroundtrip")
		}
		wire.Reset()
		r := ExportResult{Action: a, Code: ExportCommitted, Commit: statecontrol.Committed}
		if WriteExportResult(&wire, r) != nil {
			t.Fatal("resultwrite")
		}
		got, e := ReadExportResult(&wire, a)
		if e != nil || got != r {
			t.Fatal("resultread")
		}
	}
	var wire bytes.Buffer
	if WriteExportBatch(&wire, b) != nil {
		t.Fatal("batchwrite")
	}
	got, e := ReadExportBatch(&wire)
	if e != nil || len(got.Rows) != 64 || !bytes.Equal(got.Rows[0].Canonical, b.Rows[0].Canonical) {
		t.Fatal("batchread")
	}
	if 512+statecontrol.MaxExportRecords*(512+base64.StdEncoding.EncodedLen(durableaudit.MaxRecordBytes)) > MaxExportPayloadBytes {
		t.Fatal("fixed envelope cannot cover raw row quota plus metadata")
	}
}
func TestExportPureMalformedFramesRefuseBeforeAllocation(t *testing.T) {
	var h [9]byte
	copy(h[:5], []byte{'A', 'E', 'X', 'B', 1})
	binary.BigEndian.PutUint32(h[5:], MaxExportPayloadBytes+1)
	if _, e := ReadExportBatch(bytes.NewReader(h[:])); e == nil {
		t.Fatal("oversizedbody")
	}
	b := exportProtocolFixture(t, 1)
	canonical, e := exportBatchBytes(b)
	if e != nil {
		t.Fatal(e)
	}
	for _, body := range [][]byte{append([]byte(" "), canonical...), append(canonical, byte(' ')), bytes.Replace(canonical, []byte(`"LastSequence":1`), []byte(`"LastSequence":1,"LastSequence":1`), 1)} {
		copy(h[:5], []byte{'A', 'E', 'X', 'B', 1})
		n := len(body)
		if n < 1 || n > MaxExportPayloadBytes {
			t.Fatal("fixturebound")
		}
		binary.BigEndian.PutUint32(h[5:], uint32(n))
		if _, e := ReadExportBatch(bytes.NewReader(append(h[:], body...))); e == nil {
			t.Fatal("noncanonicalbody")
		}
	}
	if validExportRequest(ExportRequest{Action: ExportAction(99), Binding: b.Binding}) || validExportResult(ExportResult{Action: CaptureExport, Code: ExportCommitted, Commit: statecontrol.CommitUnknown}) {
		t.Fatal("phase/outcomemismatch")
	}
}
