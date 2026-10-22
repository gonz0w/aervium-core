// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

import (
	"strings"
	"testing"
)

// Original private fake session only; no SQL/driver/native/crypto effects.
func TestControlPureInspectFreshPreKeyManifestAndAllRelations(t *testing.T) {
	c, f, _ := pureFixture(t, true)
	out, e := c.InspectFresh()
	if e != nil || out.Commit != Committed {
		t.Fatal("emptyinspection")
	}
	manifest, empty, commit := -1, -1, -1
	for i, q := range f.calls {
		if q == qManifest.sql {
			manifest = i
		}
		if q == qEmpty.sql {
			empty = i
		}
		if q == "COMMIT" {
			commit = i
		}
		if strings.HasPrefix(q, "INSERT") || strings.HasPrefix(q, "UPDATE") || strings.HasPrefix(q, "DELETE") {
			t.Fatal("inspectionmutatedrows")
		}
	}
	if manifest < 0 || empty <= manifest || commit <= empty {
		t.Fatal("inspectionorder")
	}
	for index := 0; index < 17; index++ {
		c, f, _ := pureFixture(t, true)
		f.rows[qEmpty.sql][0][index] = []byte("t")
		out, e := c.InspectFresh()
		if e != ErrRejected || out.Commit != RolledBack {
			t.Fatal("nonemptystateadmitted", index)
		}
	}
	c, f, _ = pureFixture(t, false)
	if _, e = c.InspectFresh(); e != ErrRejected || len(f.calls) != 0 {
		t.Fatal("writerinspection")
	}
}

func TestControlPureInspectFreshUnknownCommitNeverAcknowledges(t *testing.T) {
	c, f, _ := pureFixture(t, true)
	f.tag["COMMIT"] = "SELECT 1"
	out, e := c.InspectFresh()
	if e != ErrCommitUnknown || out.Commit != CommitUnknown || !c.failed {
		t.Fatal("uncertaininspectionacknowledged")
	}
	before := len(f.calls)
	if _, e = c.InspectFresh(); e == nil || len(f.calls) != before {
		t.Fatal("uncertaininspectionretried")
	}
}
