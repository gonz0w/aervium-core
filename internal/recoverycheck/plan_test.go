// SPDX-License-Identifier: BSD-3-Clause
package recoverycheck

import (
	"math"
	"reflect"
	"slices"
	"testing"

	"github.com/gonz0w/aervium-core/internal/secretformat"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

func planFixture(t *testing.T, old statecontrol.HydratedState) (*KeyStage, KeySet) {
	t.Helper()
	_, current, addition := stagingFixture(t)
	stage, err := StageKeys(old.Iterator(), current, addition, nil)
	if err != nil {
		t.Fatal(err)
	}
	data, row, err := stage.Prepare()
	if err != nil {
		t.Fatal(err)
	}
	ring, err := secretformat.ParseKeyRing(data)
	clear(data)
	if err != nil {
		t.Fatal(err)
	}
	return stage, KeySet{ring, append(current.History, row)}
}

func TestRecoveryPlans(t *testing.T) {
	old, _, _ := stagingFixture(t)
	stage, set := planFixture(t, old)
	slices.Reverse(old.Credentials)
	other, reverse := planFixture(t, old)
	for _, reset := range []bool{false, true} {
		plan := (*KeyStage).PlanRotation
		if reset {
			plan = (*KeyStage).PlanRestore
		}
		p, err := plan(stage, set)
		if err != nil {
			t.Fatal(err)
		}
		q, err := plan(other, reverse)
		if err != nil || !reflect.DeepEqual(p, q) {
			t.Fatal("input order changed plan")
		}
		c, f := replacements(reset)
		if p.Key != c.Key || p.Consumed != 0 || len(p.Rewrap) != len(c.Rewrapped) {
			t.Fatal("incorrect replacement list")
		}
		for _, work := range p.Rewrap {
			ctx := work.From
			if ctx.WrappingKey != old.Control.ActiveKey.ID || work.Disable != reset {
				t.Fatal("incorrect source or disposition")
			}
			ctx.WrappingKey = c.Key.ID
			if ctx != work.To || !slices.ContainsFunc(c.Rewrapped, func(r statecontrol.SealedRecord) bool { return r.Context == ctx }) {
				t.Fatal("incorrect destination")
			}
		}
		if reset {
			if p.Required != 6 || !slices.Equal(p.Fresh, []secretformat.Purpose{secretformat.IAMSigning, secretformat.TLSCA, secretformat.TLSLeaf, secretformat.PaginationHMAC}) || len(p.Retire) != 6 {
				t.Fatal("restore work")
			}
			for i, id := range []byte{4, 5, 8, 33, 34, 35} {
				if p.Retire[i].Record[0] != id {
					t.Fatal("wrong retirement")
				}
			}
		} else if p.Required != 8 || len(p.Fresh)+len(p.Retire) != 0 {
			t.Fatal("rotation changed identities")
		}
		p.Rewrap[0].To.Record = secretformat.ID{}
		observed := KeySet{set.Ring, slices.Clone(set.History)}
		observed.History[3].Attempts = c.Attempts
		if reset {
			_, err = stage.BuildRestore(observed, c, f)
		} else {
			_, err = stage.BuildRotation(observed, c)
		}
		if err != nil {
			t.Fatal("changed plan affected builder")
		}
	}
}

func TestRecoveryPlanLimits(t *testing.T) {
	old, _, _ := stagingFixture(t)
	stage, set := planFixture(t, old)
	set.History[3].Attempts = maxAttempts - 6
	if p, e := stage.PlanRestore(set); e != nil || p.Consumed != maxAttempts-6 {
		t.Fatal("exact capacity")
	}
	if p, e := stage.PlanRotation(set); p != nil || e != statecontrol.ErrRejected {
		t.Fatal("rotation over capacity")
	}
	set.History[3].Attempts++
	if p, e := stage.PlanRestore(set); p != nil || e != statecontrol.ErrRejected {
		t.Fatal("short one attempt")
	}
	set.History[3].Attempts = 0
	set.History[0].Attempts++
	if p, e := stage.PlanRestore(set); p != nil || e != statecontrol.ErrRejected {
		t.Fatal("changed history")
	}
	for _, mutate := range []change{
		func(s *statecontrol.HydratedState) { s.Control.AllocationFloor = math.MaxUint64 },
		func(s *statecontrol.HydratedState) { s.Endpoint.Lifetimes = 4094 },
		func(s *statecontrol.HydratedState) { s.Endpoint.Certificates = 4095 },
		func(s *statecontrol.HydratedState) {
			s.Credentials = s.Credentials[2:]
			s.Principals = s.Principals[1:]
		},
	} {
		s := old
		mutate(&s)
		stage, set := planFixture(t, s)
		if p, e := stage.PlanRestore(set); p != nil || e != statecontrol.ErrRejected {
			t.Fatal("impossible restore")
		}
		if _, e := stage.PlanRotation(set); e != nil {
			t.Fatal("restore-only limit blocked rotation")
		}
	}
}
