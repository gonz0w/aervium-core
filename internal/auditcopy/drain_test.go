// SPDX-License-Identifier: BSD-3-Clause
package auditcopy

import (
	"encoding/binary"
	"math"
	"reflect"
	"testing"

	"github.com/gonz0w/aervium-core/internal/durableaudit"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

func TestPlanDrain(t *testing.T) {
	b, _ := vectors(t)
	makeCopy := func(first, last uint64, pair bool) Copy {
		t.Helper()
		c := Copy{Name: filename(first, last, [16]byte{1})}
		for i := first; ; i++ {
			r := durableaudit.Record{Binding: durableaudit.Binding{Environment: b.Environment, Account: string(b.Account[:])}, Sequence: i, RequestID: [16]byte{1}, Service: "iam", Action: "GetUser", Phase: "result", Result: "success"}
			binary.BigEndian.PutUint64(r.EventID[:8], i)
			if pair {
				r.Service, r.Action = "operator", "Restore"
				if i == first {
					r.Phase, r.Result = "attempt", "attempt"
				}
			}
			line, err := durableaudit.Encode(r)
			if err != nil {
				t.Fatal(err)
			}
			c.Data = append(c.Data, line...)
			if i == last {
				break
			}
		}
		return c
	}
	a, p := makeCopy(1, 63, false), makeCopy(64, 65, true)
	got, err := (Window{b, 1, 65}).PlanDrain([]Copy{p, a, p})
	want := DrainPlan{Summary: Summary{65, 2}, Bytes: uint64(len(a.Data) + len(p.Data)), Batches: []DrainBatch{{1, 63, uint64(len(a.Data))}, {64, 65, uint64(len(p.Data))}}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatal(got, err)
	}
	for _, tc := range []struct {
		last           uint64
		read, mutation int
	}{{9999, 0, 1}, {10000, 1, 1}, {10001, -1, -1}} {
		var copies []Copy
		for first := uint64(1); first <= tc.last; first += 64 {
			copies = append(copies, makeCopy(first, min(first+63, tc.last), false))
		}
		got, err := (Window{b, 1, tc.last}).PlanDrain(copies)
		if tc.last > statecontrol.MaxPendingRecords {
			if err != durableaudit.ErrAudit || !reflect.DeepEqual(got, DrainPlan{}) {
				t.Fatal("accepted oversized pending interval")
			}
			continue
		}
		if err != nil || len(got.Batches) != 157 || got.ReadAfter != tc.read || got.MutationAfter != tc.mutation || got.Batches[156].Last != tc.last {
			t.Fatal("incorrect relief", err)
		}
	}
	for _, tc := range []struct {
		seq            uint64
		read, mutation int
	}{{math.MaxUint64 - 1, 0, -1}, {math.MaxUint64, -1, -1}} {
		got, err := (Window{b, tc.seq, tc.seq}).PlanDrain([]Copy{makeCopy(tc.seq, tc.seq, false)})
		if err != nil || got.ReadAfter != tc.read || got.MutationAfter != tc.mutation || got.Batches[0].Last != tc.seq {
			t.Fatal(got, err)
		}
	}
}
