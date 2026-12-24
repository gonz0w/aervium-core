// SPDX-License-Identifier: BSD-3-Clause
package recoverycheck

import (
	"fmt"
	"testing"

	"github.com/gonz0w/aervium-core/internal/auditcopy"
	"github.com/gonz0w/aervium-core/internal/durableaudit"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

func TestStagedExports(t *testing.T) {
	for _, reset := range []bool{false, true} {
		old, _, _ := stagingFixture(t)
		stage, keys := planFixture(t, old)
		c, f := replacements(reset)
		keys.History[3].Attempts = c.Attempts
		var fresh *FreshAuthority
		if reset {
			fresh = &f
		}
		proposal, err := stage.build(keys, c, fresh)
		if err != nil {
			t.Fatal(err)
		}
		prior, err := durableaudit.Encode(durableaudit.Record{
			Binding: proposal.Pair[0].Binding, Sequence: 8, EventID: [16]byte{9}, RequestID: [16]byte{8},
			Time: durableaudit.UTC{Seconds: 200}, Service: "iam", Action: "GetUser", Phase: "result", Result: "success",
		})
		if err != nil {
			t.Fatal(err)
		}
		batch := func(last int, data []byte) auditcopy.Copy {
			return auditcopy.Copy{Name: fmt.Sprintf("audit-v1-%020d-%020d-%032x.jsonl", 8, last, 1), Data: data}
		}
		full := append([]byte(nil), prior...)
		for _, row := range proposal.Pair {
			full = append(full, row.Canonical...)
		}
		e := Exports{First: 8, Before: []auditcopy.Copy{batch(8, prior)}, After: []auditcopy.Copy{batch(10, full), batch(10, full)}}
		verify := func(change Change, copies Exports) error {
			if reset {
				return stage.VerifyRestoreExports(keys, change, f, copies)
			}
			return stage.VerifyRotationExports(keys, change, copies)
		}
		if err := verify(c, e); err != nil {
			t.Fatal(err)
		}
		for _, alter := range []func(*Change){
			func(c *Change) { c.RequestID[0]++ },
			func(c *Change) { c.EventIDs[1][0]++ },
			func(c *Change) { c.LatencyUS++ },
			func(c *Change) { c.Decision.Seconds++ },
		} {
			other := c
			alter(&other)
			if _, err := stage.build(keys, other, fresh); err != nil {
				t.Fatal("invalid alternate proposal")
			}
			if verify(other, e) != statecontrol.ErrRejected {
				t.Fatal("accepted another proposal")
			}
		}
		if fmt.Sprintf("%#v", e) != "[recovery exports redacted]" {
			t.Fatal("unredacted exports")
		}
		if verify(c, Exports{First: 7, Before: e.Before, After: e.After}) != statecontrol.ErrRejected {
			t.Fatal("missing prefix")
		}
		keys.History[3].Attempts--
		if verify(c, e) != statecontrol.ErrRejected {
			t.Fatal("lost registration attempts")
		}
	}
}
