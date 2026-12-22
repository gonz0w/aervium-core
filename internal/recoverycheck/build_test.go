// SPDX-License-Identifier: BSD-3-Clause
package recoverycheck

import (
	"fmt"
	"math"
	"reflect"
	"slices"
	"testing"

	"github.com/gonz0w/aervium-core/internal/durableaudit"
	"github.com/gonz0w/aervium-core/internal/secretformat"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

func replacements(reset bool) (Change, FreshAuthority) {
	want := fixture(2, reset)
	c := Change{Key: want.Control.ActiveKey, Attempts: want.Control.Attempts, Decision: want.Control.Watermark,
		RequestID: [16]byte{1}, EventIDs: [2][16]byte{{2}, {3}}, LatencyUS: 42}
	var fresh FreshAuthority
	for _, key := range want.Credentials {
		if reset && key.OwnerID == want.Control.BootstrapID {
			fresh = FreshAuthority{ID: key.ID, Generation: key.Generation, Issued: key.Issued, Signing: key.Secret,
				CA: want.Endpoint.CA, Leaf: want.Endpoint.Leaf}
		} else {
			c.Rewrapped = append(c.Rewrapped, key.Secret)
		}
	}
	for i, s := range want.Endpoint.Secrets {
		record := statecontrol.SealedRecord{Context: secretformat.Context{
			Environment: s.Binding.Environment, Account: s.Binding.Account, Record: s.RecordID,
			WrappingKey: s.WrappingKeyID, Purpose: secretformat.Purpose(s.Purpose)}, Bytes: s.Envelope}
		if reset {
			fresh.Secrets[i] = record
		} else {
			c.Rewrapped = append(c.Rewrapped, record)
		}
	}
	slices.Reverse(c.Rewrapped)
	return c, fresh
}

func TestRecoveryBuild(t *testing.T) {
	for _, reset := range []bool{false, true} {
		old := fixture(1, false)
		c, f := replacements(reset)
		var got *Candidate
		var err error
		action := "RotateWrappingKey"
		if reset {
			action = "Restore"
			got, err = BuildRestore(old.Iterator(), c, f)
		} else {
			got, err = BuildRotation(old.Iterator(), c)
		}
		if err != nil || got == nil {
			t.Fatal("build failed", err)
		}
		if compare(old.Iterator(), got.State.Iterator(), reset) != nil {
			t.Fatal("unusable candidate")
		}
		want := fixture(2, reset)
		if reset {
			for i := range want.Endpoint.Secrets {
				want.Endpoint.Secrets[i].Slot = 2
			}
		}
		want.Audit.PendingBytes = old.Audit.PendingBytes
		for i, row := range got.Pair {
			record, err := durableaudit.Parse(row.Canonical)
			if err != nil || record.Service != "operator" || record.Action != action || record.RequestID != c.RequestID ||
				record.EventID != c.EventIDs[i] || record.Sequence != old.Audit.Records+uint64(i+1) ||
				record.LatencyUS != 42 || record.Time.Seconds != c.Decision.Seconds ||
				record.Phase != [2]string{"attempt", "result"}[i] || record.Result != [2]string{"attempt", "success"}[i] {
				t.Fatal("operator pair mismatch")
			}
			want.Audit.PendingBytes += uint64(len(row.Canonical))
		}
		batch := statecontrol.ExportBatch{Binding: old.Control.Binding, ExportedThrough: old.Audit.Records, LastSequence: got.State.Audit.Records, Rows: got.Pair[:]}
		if batch.Validate() != nil {
			t.Fatal("invalid audit rows")
		}
		if !reflect.DeepEqual(old, fixture(1, false)) {
			t.Fatal("source changed")
		}
		// Neither the source nor supplied replacement buffers are borrowed.
		old.Principals[2].Trust.Statements[0].Principals[0].UserID = ""
		old.Endpoint.CA[0] = 0
		for _, r := range c.Rewrapped {
			r.Bytes[0] = 0
		}
		if reset {
			f.CA[0] = 0
			f.Signing.Bytes[0] = 0
			f.Secrets[2].Bytes[0] = 0
		}
		if !reflect.DeepEqual(got.State, want) {
			t.Fatal("wrong or aliased candidate")
		}
		if fmt.Sprintf("%v %#v", got, got) != "[recovery candidate redacted] [recovery candidate redacted]" {
			t.Fatal("candidate not redacted")
		}
	}
}

func TestRecoveryBuildRejections(t *testing.T) {
	for name, mutate := range map[string]func(*statecontrol.HydratedState, *Change){
		"duplicate": func(_ *statecontrol.HydratedState, c *Change) { c.Rewrapped[1] = c.Rewrapped[0] },
		"missing":   func(_ *statecontrol.HydratedState, c *Change) { c.Rewrapped = c.Rewrapped[1:] },
		"extra": func(_ *statecontrol.HydratedState, c *Change) {
			c.Rewrapped = append(c.Rewrapped, key("unused", 99, 2).Secret)
		},
		"wrong context":         func(_ *statecontrol.HydratedState, c *Change) { c.Rewrapped[0].Context.Account = "000000000002" },
		"bad envelope":          func(_ *statecontrol.HydratedState, c *Change) { c.Rewrapped[0].Bytes[0] = 0 },
		"old key":               func(s *statecontrol.HydratedState, c *Change) { c.Key = s.Control.ActiveKey },
		"old slot":              func(s *statecontrol.HydratedState, c *Change) { c.Key.Slot = s.Control.ActiveKey.Slot },
		"insufficient attempts": func(_ *statecontrol.HydratedState, c *Change) { c.Attempts = 5 },
		"time reversal":         func(_ *statecontrol.HydratedState, c *Change) { c.Decision.Seconds = 199 },
		"same event":            func(_ *statecontrol.HydratedState, c *Change) { c.EventIDs[1] = c.EventIDs[0] },
		"no request":            func(_ *statecontrol.HydratedState, c *Change) { c.RequestID = [16]byte{} },
		"sequence overflow":     func(s *statecontrol.HydratedState, _ *Change) { s.Audit.Records = math.MaxUint64 - 1 },
		"record cap": func(s *statecontrol.HydratedState, _ *Change) {
			s.Audit = durableaudit.Summary{Records: 10000, PendingRecords: 9999, PendingBytes: 4100000}
		},
		"byte cap": func(s *statecontrol.HydratedState, _ *Change) {
			s.Audit = durableaudit.Summary{Records: 10000, PendingRecords: 9000, PendingBytes: 16777216 - 4095}
		},
		"no wrapping slots": func(s *statecontrol.HydratedState, _ *Change) { s.Control.WrappingLifetimes = 4096 },
	} {
		t.Run(name, func(t *testing.T) {
			for _, reset := range []bool{false, true} {
				s := fixture(1, false)
				c, f := replacements(reset)
				mutate(&s, &c)
				var got *Candidate
				var err error
				if reset {
					got, err = BuildRestore(s.Iterator(), c, f)
				} else {
					got, err = BuildRotation(s.Iterator(), c)
				}
				if got != nil || err != statecontrol.ErrRejected {
					t.Fatal("accepted invalid input or returned partial state")
				}
			}
		})
	}
}

func TestRecoveryBuildRestoreBoundaries(t *testing.T) {
	s := fixture(1, false)
	c, f := replacements(true)
	s.Credentials = s.Credentials[2:]
	s.Endpoint.Lifetimes = 4093
	s.Endpoint.Certificates = 4094
	s.Control.WrappingLifetimes = 4095
	s.Audit = durableaudit.Summary{Records: math.MaxUint64 - 2, PendingRecords: 9998, PendingBytes: 16777216 - 4096}
	got, err := BuildRestore(s.Iterator(), c, f)
	if err != nil || got.State.Audit.Records != math.MaxUint64 || got.State.Audit.PendingRecords != 10000 || got.State.Audit.PendingBytes >= 16777216 ||
		got.State.Control.WrappingLifetimes != 4096 || got.State.Endpoint.Lifetimes != 4096 || got.State.Endpoint.Certificates != 4096 {
		t.Fatal("last available capacity")
	}
	for _, mutate := range []change{
		func(v *statecontrol.HydratedState) { v.Endpoint.Lifetimes++ },
		func(v *statecontrol.HydratedState) { v.Endpoint.Certificates++ },
		func(v *statecontrol.HydratedState) { v.Control.AllocationFloor = math.MaxUint64 },
		func(v *statecontrol.HydratedState) {
			v.Principals = []statecontrol.Principal{user("bootstrap", 9), v.Principals[1], v.Principals[2]}
		},
	} {
		bad := s
		mutate(&bad)
		if got, err := BuildRestore(bad.Iterator(), c, f); got != nil || err != statecontrol.ErrRejected {
			t.Fatal("accepted impossible restore")
		}
	}
	f.Secrets[0].Context.Record = s.Endpoint.Secrets[0].RecordID
	if got, err := BuildRestore(s.Iterator(), c, f); got != nil || err != statecontrol.ErrRejected {
		t.Fatal("accepted old CA identity")
	}
}

func TestRecoveryBuildRepeatedRestore(t *testing.T) {
	source := fixture(1, false)
	c, f := replacements(true)
	first, err := BuildRestore(source.Iterator(), c, f)
	if err != nil {
		t.Fatal(err)
	}
	c.Key = statecontrol.KeyLifetime{ID: [16]byte{3}, Slot: 3}
	c.EventIDs = [2][16]byte{{4}, {5}}
	c.RequestID = [16]byte{6}
	c.Decision.Seconds++
	for i := range c.Rewrapped {
		c.Rewrapped[i].Context.WrappingKey = c.Key.ID
		c.Rewrapped[i].Bytes = frame(1, 3)
	}
	f.Generation++
	f.ID = object("AKIA", f.Generation)
	f.Issued = c.Decision
	f.Signing = key(source.Control.BootstrapID, 12, 3).Secret
	f.CA, f.Leaf = []byte{50}, []byte{51}
	for i := range f.Secrets {
		row := &f.Secrets[i]
		row.Context.Record[0] += 10
		row.Context.WrappingKey = c.Key.ID
		row.Bytes = frame(byte(row.Context.Purpose), 3)
	}
	second, err := BuildRestore(first.State.Iterator(), c, f)
	if err != nil || second.State.Credentials[0].ID != f.ID || second.State.Audit.Records != source.Audit.Records+4 {
		t.Fatal("second restore")
	}
	for _, row := range second.State.Endpoint.Secrets {
		if row.Slot != 1 {
			t.Fatal("did not switch back to unused slot")
		}
	}
}
