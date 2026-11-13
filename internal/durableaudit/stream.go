// SPDX-License-Identifier: BSD-3-Clause
package durableaudit

import (
	"bytes"
	"context"
	"math"
	"sync"
	"time"
)

type EventRow struct {
	Binding     Binding
	Sequence    uint64
	EventID     [16]byte
	Contract    uint16
	Canonical   []byte
	RecordBytes uint32
}
type ExportState struct {
	Binding                       Binding
	Contract                      uint16
	LastSequence, ExportedThrough uint64
	PendingRecords                uint32
	PendingBytes                  uint64
}
type Summary struct{ Records, PendingRecords, PendingBytes uint64 }
type Stream struct{ state *streamState }
type streamState struct {
	mu                                               sync.Mutex
	ctx                                              context.Context
	expected                                         ExportState
	last, count, pendingCount, pendingBytes, idCount uint64
	lastID                                           [16]byte
	lastTime                                         UTC
	pair                                             *Record
	failed, finished                                 bool
	idsPhase                                         bool
}

func (Stream) String() string     { return "[durable audit stream redacted]" }
func (s Stream) GoString() string { return s.String() }
func live(ctx context.Context) bool {
	if ctx == nil || ctx.Err() != nil {
		return false
	}
	d, ok := ctx.Deadline()
	return ok && time.Now().Before(d)
}
func NewStream(ctx context.Context, expected ExportState) (*Stream, error) {
	if !live(ctx) || !ValidBinding(expected.Binding) || expected.Contract != 1 || expected.LastSequence == 0 || expected.ExportedThrough > expected.LastSequence || expected.PendingRecords > 10000 || expected.PendingBytes > 16777216 {
		return nil, ErrAudit
	}
	return &Stream{state: &streamState{ctx: ctx, expected: expected}}, nil
}
func (s *Stream) fail() error {
	if s != nil && s.state != nil {
		s.state.failed = true
	}
	return ErrAudit
}
func (s *Stream) usable() bool {
	return s != nil && s.state != nil && !s.state.failed && !s.state.finished && live(s.state.ctx)
}

// AddEvent consumes the complete history in sequence order, retaining only one
// possible pair. Historical principal/resource membership is a separate locked
// registry check by the concrete loader; Parse exposes those exact IDs.
func (s *Stream) AddEvent(row EventRow) (Record, error) {
	if s == nil || s.state == nil || !s.state.mu.TryLock() {
		return Record{}, ErrAudit
	}
	defer s.state.mu.Unlock()
	if !s.usable() {
		return Record{}, s.fail()
	}
	st := s.state
	if st.idsPhase {
		return Record{}, s.fail()
	}
	r, e := Parse(row.Canonical)
	n := len(row.Canonical)
	if n < 1 || n > MaxRecordBytes || e != nil || row.Binding != st.expected.Binding || row.Contract != 1 || row.RecordBytes != uint32(n) || r.Binding != row.Binding || r.Sequence != row.Sequence || r.EventID != row.EventID || st.last == math.MaxUint64 || row.Sequence != st.last+1 || row.Sequence > st.expected.LastSequence {
		return Record{}, s.fail()
	}
	if st.count > 0 && (r.Time.Seconds < st.lastTime.Seconds || r.Time.Seconds == st.lastTime.Seconds && r.Time.Nanoseconds < st.lastTime.Nanoseconds) {
		return Record{}, s.fail()
	}
	m, _ := mutation(r.Service, r.Action)
	if st.pair != nil {
		p := st.pair
		if r.Phase != "result" || r.Result != "success" || r.Binding != p.Binding || r.RequestID != p.RequestID || r.Service != p.Service || r.Action != p.Action || r.PrincipalID != p.PrincipalID || r.Time != p.Time || r.EventID == p.EventID || r.LatencyUS < p.LatencyUS {
			return Record{}, s.fail()
		}
		st.pair = nil
	} else if r.Phase == "attempt" {
		copy := r
		st.pair = &copy
	} else if m && r.Result == "success" {
		return Record{}, s.fail()
	}
	st.last = row.Sequence
	st.lastTime = r.Time
	st.count++
	if row.Sequence > st.expected.ExportedThrough {
		st.pendingCount++
		st.pendingBytes += uint64(len(row.Canonical))
		if st.pendingCount > 10000 || st.pendingBytes > 16777216 {
			return Record{}, s.fail()
		}
	}
	return r, nil
}

// AddEventID consumes a second fixed same-context indexed pass under the SAME
// account lock, ordered by event_id. It validates global uniqueness without an
// ever-growing in-memory history set. The concrete loader binds both passes to
// original locked rows; detached inputs themselves are never native proof.
func (s *Stream) AddEventID(id [16]byte) error {
	if s == nil || s.state == nil || !s.state.mu.TryLock() {
		return ErrAudit
	}
	defer s.state.mu.Unlock()
	if !s.usable() || id == ([16]byte{}) {
		return s.fail()
	}
	st := s.state
	if st.last != st.expected.LastSequence || st.pair != nil {
		return s.fail()
	}
	st.idsPhase = true
	if st.idCount >= st.count || st.idCount > 0 && bytes.Compare(id[:], st.lastID[:]) <= 0 {
		return s.fail()
	}
	st.lastID = id
	st.idCount++
	return nil
}
func (s *Stream) Finish() (Summary, error) {
	if s == nil || s.state == nil || !s.state.mu.TryLock() {
		return Summary{}, ErrAudit
	}
	defer s.state.mu.Unlock()
	if !s.usable() {
		return Summary{}, s.fail()
	}
	st := s.state
	if st.pair != nil || st.last != st.expected.LastSequence || st.count != st.expected.LastSequence || st.idCount != st.count || st.pendingCount != uint64(st.expected.PendingRecords) || st.pendingBytes != st.expected.PendingBytes {
		return Summary{}, s.fail()
	}
	st.finished = true
	return Summary{st.count, st.pendingCount, st.pendingBytes}, nil
}
