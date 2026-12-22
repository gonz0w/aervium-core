// SPDX-License-Identifier: BSD-3-Clause
package auditcopy

import (
	"math"
	"strings"
	"testing"

	"github.com/gonz0w/aervium-core/internal/durableaudit"
)

func TestWindowReconcilesRetriesAndRecovery(t *testing.T) {
	b, lines := vectors(t)
	w := Window{b, 1, 4}
	part := func(first, last int) Copy {
		return Copy{filename(uint64(first), uint64(last), [16]byte{1}), []byte(strings.Join(lines[first-1:last], ""))}
	}
	before := []Copy{part(4, 4), part(1, 3), part(2, 4)}
	after := []Copy{part(2, 3), part(4, 4), part(1, 1)}
	if got, err := w.Check(before); err != nil || got != (Summary{4, 3}) {
		t.Fatal(got, err)
	}
	if got, err := w.Compare(before, after); err != nil || got != ([2]Summary{{4, 3}, {4, 0}}) {
		t.Fatal(got, err)
	}
	changed := part(1, 4)
	changed.Data = []byte(strings.Replace(string(changed.Data), `"latency_us":"43"`, `"latency_us":"44"`, 1))
	if _, err := w.Check([]Copy{changed}); err != nil {
		t.Fatal("changed history must be independently valid")
	}
	for _, sets := range [][2][]Copy{
		{before, nil}, {before, after[:2]}, {before[1:2], after}, {before[:1], before[1:2]},
		{before, {changed}}, {{changed}, after},
	} {
		if got, err := w.Compare(sets[0], sets[1]); err != durableaudit.ErrAudit || got != ([2]Summary{}) {
			t.Fatal("incomplete or changed history", got, err)
		}
	}
	// A selected interval may start after a checkpoint between the two events.
	if _, err := (Window{b, 3, 4}).Check([]Copy{part(3, 4)}); err != nil {
		t.Fatal(err)
	}
}

func TestWindowRejectsInvalidSets(t *testing.T) {
	b, lines := vectors(t)
	one := func(seq uint64, data string) Copy { return Copy{filename(seq, seq, [16]byte{2}), []byte(data)} }
	first, last := one(1, lines[0]), one(4, lines[3])
	pair := Copy{filename(2, 3, [16]byte{3}), []byte(lines[1] + lines[2])}
	changed := one(1, strings.Replace(lines[0], strings.Repeat("2", 32), strings.Repeat("9", 32), 1))
	moved := one(4, strings.Replace(lines[0], `"sequence":"1"`, `"sequence":"4"`, 1))
	late := one(1, strings.Replace(lines[0], "1791820800", "1791820801", 1))
	orphan := one(2, strings.Replace(lines[2], `"sequence":"3"`, `"sequence":"2"`, 1))
	for _, c := range []Copy{changed, moved, late, orphan} {
		if _, err := Inspect(b, c); err != nil {
			t.Fatal("invalid conflict fixture")
		}
	}
	w := Window{b, 1, 4}
	other := b
	other.Account[11]++
	for _, tc := range []struct {
		window Window
		copies []Copy
	}{
		{w, nil}, {w, []Copy{first, last}}, {w, []Copy{first, pair}}, {w, []Copy{last, pair}},
		{w, []Copy{first, pair, last, changed}}, {w, []Copy{first, pair, moved}},
		{w, []Copy{last, pair, late}}, {w, []Copy{first, pair, last, one(4, lines[3][:50])}},
		{Window{b, 1, 2}, []Copy{first, orphan}},
		{Window{other, 1, 4}, []Copy{first, pair, last}},
		{Window{b, 2, 4}, []Copy{first, pair, last}},
		{Window{b, 1, 3}, []Copy{first, pair, last}},
		{Window{b, 0, 1}, []Copy{first}}, {Window{b, 4, 1}, []Copy{first}},
		{Window{b, 1, math.MaxUint64}, []Copy{first}},
	} {
		if got, err := tc.window.Check(tc.copies); err != durableaudit.ErrAudit || got != (Summary{}) {
			t.Fatal("accepted bad coverage", got, err)
		}
	}
	max := one(math.MaxUint64, strings.Replace(lines[0], `"sequence":"1"`, `"sequence":"18446744073709551615"`, 1))
	copies := make([]Copy, MaxCopies+1)
	for i := range copies {
		copies[i] = max
	}
	w = Window{b, math.MaxUint64, math.MaxUint64}
	if got, err := w.Check(copies[:MaxCopies]); err != nil || got != (Summary{1, MaxCopies - 1}) {
		t.Fatal(got, err)
	}
	if got, err := w.Check(copies); err != durableaudit.ErrAudit || got != (Summary{}) {
		t.Fatal("over copy limit", got, err)
	}
}
