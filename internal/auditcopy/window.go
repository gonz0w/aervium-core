// SPDX-License-Identifier: BSD-3-Clause
package auditcopy

import (
	"bytes"
	"math"
	"slices"

	"github.com/gonz0w/aervium-core/internal/durableaudit"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

// MaxCopies bounds a single offline input set, including retries.
const MaxCopies = 256

// Window identifies the exact inclusive interval expected in each input set.
// These limits apply to detached inspection only, never to retained history.
type Window struct {
	Binding     statecontrol.Binding
	First, Last uint64
}

// Check verifies complete coverage in any file order. Inputs must remain
// unchanged for the duration of the call.
func (w Window) Check(copies []Copy) (Summary, error) {
	_, counts, err := w.coverage(copies)
	return counts, err
}

// Compare requires two independently complete sets with identical history.
// Counts follow input order. File boundaries and retry counts may differ.
func (w Window) Compare(before, after []Copy) ([2]Summary, error) {
	return w.compare(before, after, "", nil)
}

// CompareRecovery requires the same prefix followed immediately by one
// successful operator pair. Last is the independently known pre-operation
// sequence. No later activity is allowed in the supplied copies.
func (w Window) CompareRecovery(before, after []Copy, action string) ([2]Summary, error) {
	return w.recovery(before, after, action, nil)
}

// CompareProposal also requires both original proposal records, including
// their final LFs, to match the validated recovery suffix byte for byte.
func (w Window) CompareProposal(before, after []Copy, action string, pair [2][]byte) ([2]Summary, error) {
	return w.recovery(before, after, action, &pair)
}

func (w Window) recovery(before, after []Copy, action string, pair *[2][]byte) ([2]Summary, error) {
	if (action != "Restore" && action != "RotateWrappingKey") || w.Last > math.MaxUint64-2 {
		return [2]Summary{}, durableaudit.ErrAudit
	}
	return w.compare(before, after, action, pair)
}

func (w Window) compare(before, after []Copy, action string, pair *[2][]byte) ([2]Summary, error) {
	left, a, err := w.coverage(before)
	if err != nil {
		return [2]Summary{}, err
	}
	if action != "" {
		w.Last += 2
	}
	right, b, err := w.coverage(after)
	if err != nil || !slices.EqualFunc(left, right[:len(left)], bytes.Equal) {
		return [2]Summary{}, durableaudit.ErrAudit
	}
	if action != "" {
		// coverage validates every file with ExportBatch.Validate, so an
		// attempt here already has a matching success in the final slot.
		r, err := durableaudit.Parse(right[len(left)])
		if err != nil || r.Service != "operator" || r.Action != action || r.Phase != "attempt" {
			return [2]Summary{}, durableaudit.ErrAudit
		}
		if pair != nil && !slices.EqualFunc(right[len(left):], pair[:], bytes.Equal) {
			return [2]Summary{}, durableaudit.ErrAudit
		}
	}
	return [2]Summary{a, b}, nil
}

func (w Window) coverage(copies []Copy) ([][]byte, Summary, error) {
	// Bound the difference before adding one, including at MaxUint64.
	if len(copies) == 0 || len(copies) > MaxCopies || w.First == 0 || w.Last < w.First ||
		w.Last-w.First >= uint64(len(copies)*statecontrol.MaxExportRecords) {
		return nil, Summary{}, durableaudit.ErrAudit
	}
	lines := make([][]byte, w.Last-w.First+1)
	ids := make(map[[16]byte]bool, len(lines))
	var counts Summary
	for _, c := range copies {
		rows, err := c.rows(w.Binding)
		if err != nil {
			return nil, Summary{}, err
		}
		for _, row := range rows {
			if row.Sequence < w.First || row.Sequence > w.Last {
				return nil, Summary{}, durableaudit.ErrAudit
			}
			i := row.Sequence - w.First
			if lines[i] != nil {
				if !bytes.Equal(lines[i], row.Canonical) {
					return nil, Summary{}, durableaudit.ErrAudit
				}
				counts.Duplicates++
				continue
			}
			if ids[row.EventID] {
				return nil, Summary{}, durableaudit.ErrAudit
			}
			ids[row.EventID] = true
			lines[i] = row.Canonical
			counts.Unique++
		}
	}
	if counts.Unique != len(lines) {
		return nil, Summary{}, durableaudit.ErrAudit
	}

	// Each attempt already has its matching result in the same validated
	// file. Only the first event may have an unseen predecessor.
	var prev durableaudit.Record
	for i, line := range lines {
		r, err := durableaudit.Parse(line)
		if err != nil || r.Time.Seconds < prev.Time.Seconds ||
			(r.Time.Seconds == prev.Time.Seconds && r.Time.Nanoseconds < prev.Time.Nanoseconds) ||
			(r.RequiresAttempt() && prev.Phase != "attempt" && (i != 0 || w.First == 1)) {
			return nil, Summary{}, durableaudit.ErrAudit
		}
		prev = r
	}
	return lines, counts, nil
}
