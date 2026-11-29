// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

import (
	"context"
	"github.com/gonz0w/aervium-core/internal/servicephase"
	"testing"
	"time"
)

// Existing private fake SQL only; no connection or driver is opened.
func TestControlServicePureOriginalContextEpochCeiling(t *testing.T) {
	c, f, _ := pureFixture(t, false)
	phase, e := servicephase.New(context.Background(), time.Now().Add(30*time.Second))
	if e != nil {
		t.Fatal(e)
	}
	defer phase.Fail()
	c.ctx = phase
	if phase.Promote() != nil {
		t.Fatal("promotion")
	}
	if !c.currentCeiling().IsZero() {
		t.Fatal("idleSQLceiling")
	}
	// Simulate passing the old captured startup bound without sleeping or
	// changing a host clock. The original stable phase owns the new fixed epoch.
	c.deadline = time.Now().Add(-time.Hour)
	for id := uint64(1); id < 3; id++ {
		d := time.Now().Add(time.Second)
		if phase.BeginEpoch(id, d) != nil || !c.currentCeiling().Equal(d) {
			t.Fatal("epochceiling")
		}
		if _, out, e := c.AdvanceTime(f.at); e != nil || out.Commit != Committed {
			t.Fatal("originalcontroloperation", e)
		}
		if phase.EndEpoch(id) != nil {
			t.Fatal("endepoch")
		}
	}
	before := len(f.calls)
	if _, _, e := c.AdvanceTime(f.at); e == nil || len(f.calls) != before {
		t.Fatal("idleSQL")
	}
}
