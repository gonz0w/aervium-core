// SPDX-License-Identifier: BSD-3-Clause
package secretformat

import (
	"fmt"
	"testing"
)

func TestRecoveryStageKeyRing(t *testing.T) {
	parse := func(entries ...string) *KeyRing {
		t.Helper()
		r, err := ParseKeyRing([]byte(fixtureRing(entries...)))
		if err != nil {
			t.Fatal("bad fixture")
		}
		return r
	}
	id := func(n int) ID { return ID(pattern(n, 16)) }
	active, backup := id(48), id(64)
	old := mustRing(t)
	addition := parse(fixtureEntry(32, 96))
	staged, fresh, err := old.Stage(addition, active, []ID{backup, active})
	if err != nil || fresh != id(32) || !staged.Matches(parse(fixtureEntry(64, 32), fixtureEntry(32, 96), fixtureEntry(48, 0))) {
		t.Fatal("retained or added version missing")
	}
	if staged.Matches(old) || staged.Matches(parse(fixtureEntry(32, 96), fixtureEntry(48, 0), fixtureEntry(64, 33))) ||
		staged.Matches(nil) || (*KeyRing)(nil).Matches(staged) || new(KeyRing).Matches(new(KeyRing)) {
		t.Fatal("matched changed or empty key ring")
	}
	if !old.Matches(mustRing(t)) || !addition.Matches(parse(fixtureEntry(32, 96))) {
		t.Fatal("input modified")
	}
	encoded, err := staged.Encode()
	if err != nil || string(encoded) != fixtureRing(fixtureEntry(32, 96), fixtureEntry(48, 0), fixtureEntry(64, 32)) {
		t.Fatal("canonical encoding")
	}
	if fmt.Sprintf("%#v", staged) != "[wrapping-key ring redacted]" {
		t.Fatal("unredacted result")
	}

	for _, tc := range []struct {
		old, next *KeyRing
		active    ID
		required  []ID
	}{
		{nil, addition, active, nil}, {old, nil, active, nil}, {old, old, active, nil},
		{old, parse(fixtureEntry(48, 96)), active, nil}, {old, parse(fixtureEntry(32, 32)), active, nil},
		{old, addition, id(32), nil}, {old, addition, active, []ID{id(32)}}, {old, addition, active, []ID{{}}},
		{old, addition, active, make([]ID, maxKeys+1)},
	} {
		if got, key, e := tc.old.Stage(tc.next, tc.active, tc.required); e != ErrKeyRing || got != nil || key != (ID{}) {
			t.Fatal("accepted invalid ring change")
		}
	}
	entries := make([]string, 0, maxKeys)
	for i := 1; i < maxKeys; i++ {
		entries = append(entries, fixtureEntry(i, i))
	}
	full, _, err := parse(entries...).Stage(addition, id(1), nil)
	if err != nil || len(full.keys) != maxKeys {
		t.Fatal("last slot refused")
	}
	if got, _, e := full.Stage(parse(fixtureEntry(100, 101)), id(1), nil); e != ErrKeyRing || got != nil {
		t.Fatal("full ring accepted")
	}
}
