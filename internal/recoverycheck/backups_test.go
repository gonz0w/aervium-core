// SPDX-License-Identifier: BSD-3-Clause
package recoverycheck

import (
	"testing"

	"github.com/gonz0w/aervium-core/internal/secretformat"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

func TestRecoveryRetainedBackups(t *testing.T) {
	source, current, addition := stagingFixture(t)
	first, older := fixture(1, false), fixture(3, false)
	sealFixture(t, &first)
	sealFixture(t, &older)
	type copies map[secretformat.ID][]*statecontrol.StateIterator
	images := func() copies {
		return copies{{1}: {first.Iterator()}, {3}: {older.Iterator(), older.Iterator()}}
	}
	required := []secretformat.ID{{3}, {1}}
	stage, err := StageWithBackups(source.Iterator(), current, addition, required, images())
	if err != nil || stage == nil {
		t.Fatal("readable backups rejected")
	}
	reject := func(keys KeySet, ids []secretformat.ID, supplied copies) {
		t.Helper()
		if got, err := StageWithBackups(source.Iterator(), keys, addition, ids, supplied); got != nil || err != statecontrol.ErrRejected {
			t.Fatal("invalid inventory yielded a stage or unexpected error")
		}
	}
	wrong := current
	wrong.Ring = syntheticRing(t, [2]byte{1, 11}, [2]byte{3, 44})
	reject(wrong, required, images())
	reject(current, required[:1], images())
	reject(current, required, nil)
	reject(current, []secretformat.ID{{1}, {1}}, images())
	reject(current, []secretformat.ID{{2}}, copies{{2}: {first.Iterator()}})
	for _, group := range [][]*statecontrol.StateIterator{nil, {nil}, {first.Iterator()}} {
		m := images()
		m[secretformat.ID{3}] = group
		reject(current, required, m)
	}

	foreign := fixture(3, false)
	foreign.Control.Binding.Environment[0]++
	for i := range foreign.Credentials {
		foreign.Credentials[i].Secret.Context.Environment = foreign.Control.Binding.Environment
	}
	for i := range foreign.Endpoint.Secrets {
		foreign.Endpoint.Secrets[i].Binding.Environment = foreign.Control.Binding.Environment
	}
	sealFixture(t, &foreign)
	if snapshot, err := read(foreign.Iterator()); err != nil || !backupReadable(current.Ring, snapshot) {
		t.Fatal("invalid foreign fixture")
	}
	mixed := images()
	mixed[secretformat.ID{3}][1] = foreign.Iterator()
	reject(current, required, mixed)

	// Keep one good copy under the same ID. Corrupt only the last copy.
	for n := range len(older.Credentials) + len(older.Endpoint.Secrets) {
		damaged := fixture(3, false)
		sealFixture(t, &damaged)
		var data []byte
		if n < len(damaged.Credentials) {
			data = damaged.Credentials[n].Secret.Bytes
		} else {
			data = damaged.Endpoint.Secrets[n-len(damaged.Credentials)].Envelope
		}
		data[len(data)-1] ^= 1
		m := images()
		m[secretformat.ID{3}][1] = damaged.Iterator()
		reject(current, required, m)
	}
}
