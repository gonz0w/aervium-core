// SPDX-License-Identifier: BSD-3-Clause

// Package auditcopy inspects detached v1 copies. It has no file, database,
// custody or checkpoint authority.
package auditcopy

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"github.com/gonz0w/aervium-core/internal/durableaudit"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

// Copy holds a single leaf name and the entire corresponding file contents.
type Copy struct {
	Name string
	Data []byte
}

func (Copy) String() string     { return "[audit copy redacted]" }
func (c Copy) GoString() string { return c.String() }

type Summary struct {
	Unique, Duplicates int
}

func filename(first, last uint64, suffix [16]byte) string {
	return fmt.Sprintf("audit-v1-%020d-%020d-%x.jsonl", first, last, suffix)
}

// Prepare checks the actual detached image before the first exclusive create.
// The capture may extend beyond the prefix selected for this particular file.
func Prepare(b statecontrol.ExportBatch, suffix [16]byte) (Copy, error) {
	if len(b.Rows) == 0 || suffix == ([16]byte{}) || b.Validate() != nil {
		return Copy{}, durableaudit.ErrAudit
	}
	c := Copy{
		Name: filename(b.Rows[0].Sequence, b.Rows[len(b.Rows)-1].Sequence, suffix),
		Data: make([]byte, 0, len(b.Rows)*durableaudit.MaxRecordBytes),
	}
	for _, row := range b.Rows {
		c.Data = append(c.Data, row.Canonical...)
	}
	if _, err := Inspect(b.Binding, c); err != nil {
		return Copy{}, err
	}
	return c, nil
}

// ValidName checks a detached leaf name before reading its contents.
func ValidName(name string) bool {
	_, _, ok := bounds(name)
	return ok
}

func bounds(name string) (uint64, uint64, bool) {
	const prefix, extension = "audit-v1-", ".jsonl"
	if len(name) != len(prefix)+20+1+20+1+32+len(extension) {
		return 0, 0, false
	}
	start, rest, _ := strings.Cut(strings.TrimPrefix(name, prefix), "-")
	end, random, _ := strings.Cut(rest, "-")
	first, err := strconv.ParseUint(start, 10, 64)
	if err != nil || first == 0 {
		return 0, 0, false
	}
	last, err := strconv.ParseUint(end, 10, 64)
	if err != nil || last < first || last-first >= statecontrol.MaxExportRecords {
		return 0, 0, false
	}
	var suffix [16]byte
	s := strings.TrimSuffix(random, extension)
	if len(s) != hex.EncodedLen(len(suffix)) {
		return 0, 0, false
	}
	_, err = hex.Decode(suffix[:], []byte(s))
	return first, last, err == nil && suffix != ([16]byte{}) && name == filename(first, last, suffix)
}

func decodeRow(line []byte) (durableaudit.EventRow, durableaudit.UTC, error) {
	n := len(line)
	if n < 1 || n > durableaudit.MaxRecordBytes || line[n-1] != '\n' {
		return durableaudit.EventRow{}, durableaudit.UTC{}, durableaudit.ErrAudit
	}
	r, err := durableaudit.Parse(line)
	if err != nil {
		return durableaudit.EventRow{}, durableaudit.UTC{}, durableaudit.ErrAudit
	}
	return durableaudit.EventRow{
		Binding: r.Binding, Sequence: r.Sequence, EventID: r.EventID,
		Contract: 1, Canonical: line, RecordBytes: uint32(n),
	}, r.Time, nil
}

func (c Copy) rows(binding statecontrol.Binding) ([]durableaudit.EventRow, error) {
	first, last, ok := bounds(c.Name)
	if !ok || len(c.Data) == 0 || len(c.Data) > statecontrol.MaxExportBytes {
		return nil, durableaudit.ErrAudit
	}
	remaining := last - first + 1
	b := statecontrol.ExportBatch{Binding: binding, ExportedThrough: first - 1, LastSequence: last}
	var prev durableaudit.UTC
	for line := range bytes.Lines(c.Data) {
		if remaining == 0 {
			return nil, durableaudit.ErrAudit
		}
		row, timestamp, err := decodeRow(line)
		if err != nil || timestamp.Seconds < prev.Seconds || (timestamp.Seconds == prev.Seconds && timestamp.Nanoseconds < prev.Nanoseconds) {
			return nil, durableaudit.ErrAudit
		}
		prev = timestamp
		b.Rows = append(b.Rows, row)
		remaining--
	}
	// Validate allows a selected prefix. A named file must cover its full
	// advertised range before it can participate in a comparison.
	if remaining != 0 || b.Validate() != nil {
		return nil, durableaudit.ErrAudit
	}
	return b.Rows, nil
}

// Inspect validates one complete copy or compares two, including partial
// overlap. Inputs must remain unchanged during inspection. Counts say nothing
// about gaps between files or the completeness of the underlying history.
func Inspect(binding statecontrol.Binding, copies ...Copy) (Summary, error) {
	if len(copies) < 1 || len(copies) > 2 {
		return Summary{}, durableaudit.ErrAudit
	}
	first, err := copies[0].rows(binding)
	if err != nil {
		return Summary{}, err
	}
	result := Summary{Unique: len(first)}
	if len(copies) < 2 {
		return result, nil
	}
	second, err := copies[1].rows(binding)
	if err != nil {
		return Summary{}, err
	}

	// Each file already has unique IDs and consecutive sequences. Only
	// collisions across the two files remain to be checked.
	byID := make(map[[16]byte][]byte, len(first))
	for _, row := range first {
		byID[row.EventID] = row.Canonical
	}
	for _, row := range second {
		if line, seen := byID[row.EventID]; seen {
			if !bytes.Equal(line, row.Canonical) {
				return Summary{}, durableaudit.ErrAudit
			}
			result.Duplicates++
		} else if row.Sequence >= first[0].Sequence && row.Sequence <= first[len(first)-1].Sequence {
			return Summary{}, durableaudit.ErrAudit
		} else {
			result.Unique++
		}
	}
	return result, nil
}
