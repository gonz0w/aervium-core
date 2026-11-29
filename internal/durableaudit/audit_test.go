// SPDX-License-Identifier: BSD-3-Clause
package durableaudit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"strings"
	"testing"
	"time"
)

const literalRead = `{"format":"aervium-audit","version":1,"environment_id":"11111111111111111111111111111111","event_id":"22222222222222222222222222222222","sequence":"1","time_seconds":"1791820800","time_nanoseconds":"000000001","request_id":"33333333333333333333333333333333","service":"iam","action":"GetUser","account":"000000000001","principal_id":"AIDAAAAAAAAAAAAAAAAAA","result":"success","code":"","resource_id":"AIDABBBBBBBBBBBBBBBBB","phase":"result","latency_us":"42"}` + "\n"

func testRecord(t *testing.T) Record {
	t.Helper()
	r, e := Parse([]byte(literalRead))
	if e != nil {
		t.Fatal("literal rejected")
	}
	return r
}
func testContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}
func event(t *testing.T, r Record) EventRow {
	t.Helper()
	b, e := Encode(r)
	if e != nil {
		t.Fatal(e)
	}
	return EventRow{r.Binding, r.Sequence, r.EventID, 1, b, uint32(len(b))}
}
func TestDurableAuditPureLiteralAndCanonicalRefusals(t *testing.T) {
	r := testRecord(t)
	b, e := Encode(r)
	if e != nil || string(b) != literalRead {
		t.Fatal("canonical literal mismatch")
	}
	sum := sha256.Sum256(b)
	if hex.EncodeToString(sum[:]) != "2faeb4858dfca3096d11a601b5054ba699d3e8b026eb4cf570a658abc803fcd5" {
		t.Fatal("independent historical vector mismatch")
	}
	for _, bad := range []string{" " + literalRead, strings.TrimSuffix(literalRead, "\n"), literalRead + "\n", strings.Replace(literalRead, "\n", "\r\n", 1), strings.Replace(literalRead, `"version":1`, `"version":1,"version":1`, 1), strings.Replace(literalRead, `"version":1`, `"version":1,"unknown":1`, 1), strings.Replace(literalRead, `"sequence":"1"`, `"sequence":"01"`, 1), strings.Replace(literalRead, `"time_nanoseconds":"000000001"`, `"time_nanoseconds":"1"`, 1), strings.Replace(literalRead, "aervium-audit", `\u0061ervium-audit`, 1), strings.Repeat("x", 2049), strings.Replace(literalRead, "GetUser", "AssumeRole", 1), strings.Replace(literalRead, `"version":1,`, "", 1)} {
		if _, e := Parse([]byte(bad)); e != ErrAudit {
			t.Fatal("noncanonical record accepted")
		}
	}
	for _, change := range []func(*Record){func(r *Record) { r.Sequence = 0 }, func(r *Record) { r.Time.Seconds = 253402300800 }, func(r *Record) { r.Time.Nanoseconds = -1 }, func(r *Record) { r.LatencyUS = 1 << 63 }, func(r *Record) { r.EventID = [16]byte{} }, func(r *Record) { r.PrincipalID = "AK" + "IA" + strings.Repeat("A", 16) }, func(r *Record) { r.Result = "error" }, func(r *Record) { r.Phase = "attempt"; r.Result = "attempt" }, func(r *Record) { r.Service = "operator"; r.Action = "Provision" }} {
		bad := r
		change(&bad)
		if _, e := Encode(bad); e != ErrAudit {
			t.Fatal("invalid metadata accepted")
		}
	}
	r.Sequence = math.MaxUint64
	r.Time = UTC{253402300799, 999999999}
	r.LatencyUS = math.MaxInt64
	b, e = Encode(r)
	decoded, e2 := Parse(b)
	if e != nil || e2 != nil || decoded != r {
		t.Fatal("full scalar range narrowed")
	}
}
func pair(t *testing.T) (EventRow, EventRow) {
	r := testRecord(t)
	r.Action = "CreateUser"
	r.Phase = "attempt"
	r.Result = "attempt"
	r.ResourceID = ""
	a := event(t, r)
	r.Sequence = 2
	r.EventID[0] = 0x23
	r.Phase = "result"
	r.Result = "success"
	r.ResourceID = "AIDABBBBBBBBBBBBBBBBB"
	r.LatencyUS++
	return a, event(t, r)
}
func stream(t *testing.T, rows ...EventRow) *Stream {
	t.Helper()
	var n uint64
	for _, r := range rows {
		n += uint64(len(r.Canonical))
	}
	s, e := NewStream(testContext(t), ExportState{rows[0].Binding, 1, uint64(len(rows)), 0, uint32(len(rows)), n})
	if e != nil {
		t.Fatal(e)
	}
	return s
}
func TestDurableAuditPureStreamingPairCountersAndCopies(t *testing.T) {
	a, b := pair(t)
	s := stream(t, a, b)
	copy := *s
	for _, r := range []EventRow{a, b} {
		if _, e := s.AddEvent(r); e != nil {
			t.Fatal(e)
		}
	}
	for _, id := range [][16]byte{a.EventID, b.EventID} {
		if e := copy.AddEventID(id); e != nil {
			t.Fatal(e)
		}
	}
	out, e := s.Finish()
	if e != nil || out.Records != 2 || out.PendingRecords != 2 || out.PendingBytes != uint64(len(a.Canonical)+len(b.Canonical)) {
		t.Fatal("exact counters lost")
	}
	if _, e := copy.Finish(); e != ErrAudit {
		t.Fatal("copy revived finished stream")
	}
}
func TestDurableAuditPurePairAndIndexFailuresAreTerminal(t *testing.T) {
	for _, kind := range []string{"gap", "indexed-id", "indexed-context", "size", "version", "pair-request", "pair-time", "pair-principal", "error-pair", "latency", "duplicate-id", "missing-id-pass", "counter", "early-id", "time-regression"} {
		t.Run(kind, func(t *testing.T) {
			a, b := pair(t)
			s := stream(t, a, b)
			if kind == "counter" {
				s.state.expected.PendingBytes++
			}
			if kind == "early-id" {
				if s.AddEventID(a.EventID) != ErrAudit {
					t.Fatal("early id phase accepted")
				}
				return
			}
			if _, e := s.AddEvent(a); e != nil {
				t.Fatal(e)
			}
			r, _ := Parse(b.Canonical)
			switch kind {
			case "gap":
				b.Sequence++
			case "indexed-id":
				b.EventID[0]++
			case "indexed-context":
				b.Binding.Account = "999999999999"
			case "size":
				b.RecordBytes++
			case "version":
				b.Contract++
			case "pair-request":
				r.RequestID[0]++
				b = event(t, r)
			case "pair-time":
				r.Time.Nanoseconds++
				b = event(t, r)
			case "pair-principal":
				r.PrincipalID = ""
				b = event(t, r)
			case "error-pair":
				r.Result = "error"
				r.Code = "AccessDenied"
				b = event(t, r)
			case "latency":
				r.LatencyUS = 0
				b = event(t, r)
			case "time-regression":
				r.Time.Seconds--
				b = event(t, r)
			}
			_, e := s.AddEvent(b)
			if kind != "duplicate-id" && kind != "missing-id-pass" && kind != "counter" {
				if e != ErrAudit {
					t.Fatal("mismatch accepted")
				}
				if _, e = s.AddEvent(b); e != ErrAudit {
					t.Fatal("failed stream revived")
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			if kind != "missing-id-pass" {
				if s.AddEventID(a.EventID) != nil {
					t.Fatal("id")
				}
				second := b.EventID
				if kind == "duplicate-id" {
					second = a.EventID
				}
				e = s.AddEventID(second)
				if kind == "duplicate-id" && e != ErrAudit {
					t.Fatal("duplicate accepted")
				}
			}
			if _, e = s.Finish(); e != ErrAudit {
				t.Fatal("incomplete counters/ids accepted")
			}
		})
	}
}
func TestDurableAuditPureCheckpointAndBoundedHistory(t *testing.T) {
	r := testRecord(t)
	a := event(t, r)
	ctx := testContext(t)
	s, e := NewStream(ctx, ExportState{r.Binding, 1, 1, 1, 0, 0})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.AddEvent(a); e != nil || s.AddEventID(a.EventID) != nil {
		t.Fatal("exported row rejected")
	}
	if out, e := s.Finish(); e != nil || out.PendingBytes != 0 {
		t.Fatal("exported counted pending")
	}
	for _, state := range []ExportState{{r.Binding, 1, 0, 0, 0, 0}, {r.Binding, 1, 1, 2, 0, 0}, {r.Binding, 1, 1, 0, 10001, 0}, {r.Binding, 1, 1, 0, 1, 16777217}} {
		if _, e := NewStream(ctx, state); e != ErrAudit {
			t.Fatal("bad export state")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	cancel()
	if _, e := NewStream(ctx, ExportState{r.Binding, 1, 1, 0, 1, uint64(len(a.Canonical))}); e != ErrAudit {
		t.Fatal("cancellation accepted")
	}
	// A deliberately long historical stream retains one record only. No event
	// payload list or global event-ID map is retained by the production state.
	const total = 10001
	s, e = NewStream(testContext(t), ExportState{r.Binding, 1, total, total, 0, 0})
	if e != nil {
		t.Fatal(e)
	}
	for i := uint64(1); i <= total; i++ {
		r.Sequence = i
		r.EventID = [16]byte{}
		r.EventID[14] = byte(i >> 8)
		r.EventID[15] = byte(i & 255)
		row := event(t, r)
		if _, e = s.AddEvent(row); e != nil {
			t.Fatal(e)
		}
	}
	for i := uint64(1); i <= total; i++ {
		var id [16]byte
		id[14] = byte(i >> 8)
		id[15] = byte(i & 255)
		if e = s.AddEventID(id); e != nil {
			t.Fatal(e)
		}
	}
	if _, e = s.Finish(); e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal([]byte(s.String()), []byte("[durable audit stream redacted]")) {
		t.Fatal("format")
	}
}
