// SPDX-License-Identifier: BSD-3-Clause
package recoverycheck

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/gonz0w/aervium-core/internal/secretformat"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

// Synthetic v1 entries. Each pair specifies an ID byte and a material byte.
func syntheticRing(t *testing.T, entries ...[2]byte) *secretformat.KeyRing {
	t.Helper()
	var items []string
	for _, entry := range entries {
		material := bytes.Repeat([]byte{entry[1]}, 32)
		items = append(items, fmt.Sprintf(`{"id":"%x","key":"%s"}`, secretformat.ID{entry[0]}, base64.RawURLEncoding.EncodeToString(material)))
	}
	r, err := secretformat.ParseKeyRing([]byte(`{"format":"aervium-wrapping-keys","version":1,"keys":[` + strings.Join(items, ",") + `]} `))
	if err != nil {
		t.Fatal("bad synthetic ring")
	}
	return r
}

func stagingFixture(t *testing.T) (statecontrol.HydratedState, KeySet, *secretformat.KeyRing) {
	t.Helper()
	old := fixture(1, false)
	old.Control.WrappingLifetimes = 3
	old.Control.Attempts = maxAttempts
	current := KeySet{Ring: syntheticRing(t, [2]byte{1, 11}, [2]byte{3, 33}), History: []Lifetime{
		{old.Control.Binding, statecontrol.KeyLifetime{ID: [16]byte{4}, Slot: 4096}, 14},
		{old.Control.Binding, old.Control.ActiveKey, old.Control.Attempts},
		{old.Control.Binding, statecontrol.KeyLifetime{ID: [16]byte{3}, Slot: 3}, 13},
	}}
	return old, current, syntheticRing(t, [2]byte{2, 22})
}

func TestRecoveryKeyStage(t *testing.T) {
	old, current, addition := stagingFixture(t)
	stage, err := StageKeys(old.Iterator(), current, addition, []secretformat.ID{{3}})
	if err != nil {
		t.Fatal(err)
	}
	data, registration, err := stage.Prepare()
	if err != nil || registration.Binding != old.Control.Binding || registration.Key != (statecontrol.KeyLifetime{ID: [16]byte{2}, Slot: 2}) || registration.Attempts != 0 {
		t.Fatal("did not allocate unused slot at zero")
	}
	observed, err := secretformat.ReadKeyRing(bytes.NewReader(data))
	if err != nil || !observed.Matches(syntheticRing(t, [2]byte{3, 33}, [2]byte{1, 11}, [2]byte{2, 22})) {
		t.Fatal("incorrect prepared versions")
	}
	clear(data)
	// Mutating the caller's snapshot, input slices or encoded bytes cannot
	// change the stage. Neither catalog order nor file entry order matters.
	history := append(slices.Clone(current.History), registration)
	slices.Reverse(history)
	if stage.CheckRegistration(KeySet{observed, history}) != nil {
		t.Fatal("initial registration refused")
	}
	current.History[0].Attempts = 0
	old.Principals[0].Name = "changed"
	again, _, err := stage.Prepare()
	if err != nil || len(again) == 0 || again[0] != '{' {
		t.Fatal("output aliased stage")
	}
	for _, reset := range []bool{false, true} {
		c, f := replacements(reset)
		history[0].Attempts = c.Attempts
		set := KeySet{observed, history}
		if stage.CheckRegistration(set) != statecontrol.ErrRejected {
			t.Fatal("consumed ledger treated as fresh registration")
		}
		var candidate *Candidate
		if reset {
			candidate, err = stage.BuildRestore(set, c, f)
		} else {
			candidate, err = stage.BuildRotation(set, c)
		}
		if err != nil || candidate == nil || candidate.State.Control.ActiveKey != registration.Key || candidate.State.Control.WrappingLifetimes != 4 ||
			candidate.State.Control.Attempts != c.Attempts || candidate.State.Principals[0].Name != "bootstrap" {
			t.Fatal("incorrect staged recovery")
		}
	}
	if fmt.Sprintf("%#v %v %#v", stage, current, registration) != "[key stage redacted] [recovery keys redacted] [wrapping lifetime redacted]" {
		t.Fatal("stage formatting")
	}
}

func TestRecoveryKeyStageRefusals(t *testing.T) {
	for name, change := range map[string]func(*KeySet){
		"missing":             func(s *KeySet) { s.History = s.History[1:] },
		"different binding":   func(s *KeySet) { s.History[0].Binding.Environment[0]++ },
		"repeated slot":       func(s *KeySet) { s.History[0].Key.Slot = 3 },
		"repeated ID":         func(s *KeySet) { s.History[0].Key.ID = s.History[1].Key.ID },
		"zero slot":           func(s *KeySet) { s.History[0].Key.Slot = 0 },
		"oversize slot":       func(s *KeySet) { s.History[0].Key.Slot = 4097 },
		"old ledger overflow": func(s *KeySet) { s.History[0].Attempts = maxAttempts + 1 },
		"active mismatch":     func(s *KeySet) { s.History[1].Attempts-- },
		"absent active":       func(s *KeySet) { s.History[1].Key.ID[0] = 8 },
		"missing backup":      func(s *KeySet) { s.Ring = syntheticRing(t, [2]byte{1, 11}) },
		"retired ID":          func(s *KeySet) { s.History[0].Key.ID[0] = 2 },
	} {
		t.Run(name, func(t *testing.T) {
			old, set, addition := stagingFixture(t)
			change(&set)
			if got, err := StageKeys(old.Iterator(), set, addition, []secretformat.ID{{3}}); got != nil || err != statecontrol.ErrRejected {
				t.Fatal("accepted bad source")
			}
		})
	}
	old, set, addition := stagingFixture(t)
	old.Control.WrappingLifetimes = maxLifetimes
	set.History = make([]Lifetime, maxLifetimes)
	for i := range set.History {
		id := [16]byte{byte(i), byte(i >> 8), 7}
		set.History[i] = Lifetime{old.Control.Binding, statecontrol.KeyLifetime{ID: id, Slot: uint16(i + 1)}, 0}
	}
	set.History[0] = Lifetime{old.Control.Binding, old.Control.ActiveKey, old.Control.Attempts}
	if got, err := StageKeys(old.Iterator(), set, addition, nil); got != nil || err != statecontrol.ErrRejected {
		t.Fatal("exhausted catalog")
	}
	old.Control.WrappingLifetimes--
	set.History = set.History[:maxLifetimes-1]
	got, err := StageKeys(old.Iterator(), set, addition, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, row, err := got.Prepare(); err != nil || row.Key.Slot != maxLifetimes {
		t.Fatal("last slot")
	}
}

func TestRecoveryReadbackRefusals(t *testing.T) {
	old, set, addition := stagingFixture(t)
	stage, err := StageKeys(old.Iterator(), set, addition, nil)
	if err != nil {
		t.Fatal(err)
	}
	c, f := replacements(true)
	valid := syntheticRing(t, [2]byte{1, 11}, [2]byte{2, 22}, [2]byte{3, 33})
	for name, alter := range map[string]func(*KeySet, *Change){
		"old file":              func(s *KeySet, _ *Change) { s.Ring = set.Ring },
		"lost backup":           func(s *KeySet, _ *Change) { s.Ring = syntheticRing(t, [2]byte{1, 11}, [2]byte{2, 22}) },
		"backup replaced":       func(s *KeySet, _ *Change) { s.Ring = syntheticRing(t, [2]byte{1, 11}, [2]byte{2, 22}, [2]byte{3, 34}) },
		"reset retired ledger":  func(s *KeySet, _ *Change) { s.History[0].Attempts = 0 },
		"changed active ledger": func(s *KeySet, _ *Change) { s.History[1].Attempts-- },
		"renumbered":            func(s *KeySet, _ *Change) { s.History[0].Key.Slot = 4 },
		"missing new":           func(s *KeySet, _ *Change) { s.History = s.History[:3] },
		"duplicate":             func(s *KeySet, _ *Change) { s.History[3] = s.History[0] },
		"changed reservations":  func(s *KeySet, _ *Change) { s.History[3].Attempts++ },
		"substitute slot":       func(s *KeySet, c *Change) { c.Key.Slot = 4; s.History[3].Key = c.Key },
	} {
		t.Run(name, func(t *testing.T) {
			observed := KeySet{valid, append(slices.Clone(set.History), Lifetime{old.Control.Binding, c.Key, c.Attempts})}
			change := c
			alter(&observed, &change)
			if got, err := stage.BuildRestore(observed, change, f); got != nil || err != statecontrol.ErrRejected {
				t.Fatal("accepted changed restore readback")
			}
			rotation, _ := replacements(false)
			rotation.Key = change.Key
			if got, err := stage.BuildRotation(observed, rotation); got != nil || err != statecontrol.ErrRejected {
				t.Fatal("accepted changed rotation readback")
			}
		})
	}
}
