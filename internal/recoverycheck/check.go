// SPDX-License-Identifier: BSD-3-Clause

// Package recoverycheck builds and compares detached restart metadata before
// and after one offline operation. Typed checks also open sealed payloads.
// No comparison can prove commit, switch targets or authorize startup.
package recoverycheck

import (
	"bytes"
	"reflect"

	"github.com/gonz0w/aervium-core/internal/durableaudit"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

// Restore checks the authority reset before any subsequent export or request.
// Both iterators are single-use. Failure returns no state or record details.
func Restore(source, result *statecontrol.StateIterator) error {
	return compare(source, result, true)
}

// Rotation checks that moving to a new wrapping lifetime preserved authority.
func Rotation(source, result *statecontrol.StateIterator) error {
	return compare(source, result, false)
}

const (
	userKind  = 1
	accessKey = 3
	session   = 4
)

type snapshot struct {
	statecontrol.HydratedState
	keys    map[string]statecontrol.Credential
	records map[[16]byte]bool
}

func ordered(a, b statecontrol.UTC) bool {
	return a.Seconds < b.Seconds || a.Seconds == b.Seconds && a.Nanoseconds <= b.Nanoseconds
}

func validTime(t statecontrol.UTC) bool {
	return t.Seconds >= 0 && t.Seconds <= 253402300799 && t.Nanoseconds >= 0 && t.Nanoseconds < 1000000000
}

func validAudit(s durableaudit.Summary) bool {
	return s.Records > 0 && s.PendingRecords <= s.Records && s.PendingRecords <= 10000 &&
		s.PendingBytes >= s.PendingRecords && s.PendingBytes <= 16777216 &&
		s.PendingBytes <= s.PendingRecords*durableaudit.MaxRecordBytes
}

// Reuse the worker's canonical record, context, owner and quota checks before
// comparing the two images. Index by immutable identity, never by row position.
func read(it *statecontrol.StateIterator) (*snapshot, error) {
	a := statecontrol.NewStateAssembler()
	for {
		row, ok, err := it.Next()
		if err != nil {
			return nil, statecontrol.ErrRejected
		}
		if !ok {
			break
		}
		if a.Add(row) != nil {
			return nil, statecontrol.ErrRejected
		}
	}
	s, err := a.Finish()
	if err != nil {
		return nil, statecontrol.ErrRejected
	}
	if !validAudit(s.Audit) {
		return nil, statecontrol.ErrRejected
	}
	v := &snapshot{s, make(map[string]statecontrol.Credential), make(map[[16]byte]bool)}
	for _, row := range s.Endpoint.Secrets {
		if row.WrappingKeyID != s.Control.ActiveKey.ID {
			return nil, statecontrol.ErrRejected
		}
		v.records[row.RecordID] = true
	}
	perUser := make(map[string]int)
	for _, k := range s.Credentials {
		c := k.Secret.Context
		if c.WrappingKey != s.Control.ActiveKey.ID || v.records[c.Record] || !validTime(k.Issued) || !ordered(k.Issued, s.Control.Watermark) {
			return nil, statecontrol.ErrRejected
		}
		if k.Kind == accessKey {
			perUser[k.OwnerID]++
			if perUser[k.OwnerID] > 2 || k.Status != "Active" && k.Status != "Inactive" ||
				k.SessionName != "" || k.TokenHash != ([32]byte{}) || k.Expires != (statecontrol.UTC{}) {
				return nil, statecontrol.ErrRejected
			}
		} else if k.Status != "" || k.SessionName == "" || !validTime(k.Expires) ||
			k.Expires.Nanoseconds != k.Issued.Nanoseconds || k.Expires.Seconds-k.Issued.Seconds < 900 || k.Expires.Seconds-k.Issued.Seconds > 43200 {
			return nil, statecontrol.ErrRejected
		}
		v.records[c.Record] = true
		v.keys[k.ID] = k
	}
	if uint64(s.Control.Attempts) < uint64(len(v.records)) {
		return nil, statecontrol.ErrRejected
	}
	return v, nil
}

func compare(source, result *statecontrol.StateIterator, reset bool) error {
	old, err := read(source)
	if err != nil {
		return err
	}
	next, err := read(result)
	if err != nil {
		return err
	}
	return compareSnapshots(old, next, reset)
}

func compareSnapshots(old, next *snapshot, reset bool) error {
	a, b := old.Control, next.Control
	if a.Binding != b.Binding || a.BootstrapID != b.BootstrapID || a.BootstrapGeneration != b.BootstrapGeneration ||
		!ordered(a.Watermark, b.Watermark) || a.ActiveKey.ID == b.ActiveKey.ID || a.ActiveKey.Slot == b.ActiveKey.Slot ||
		b.WrappingLifetimes <= a.WrappingLifetimes || b.AllocationFloor < a.AllocationFloor {
		return statecontrol.ErrRejected
	}
	// A committed operator mutation adds at least its attempt/result pair.
	// No checkpoint may advance during this comparison.
	x, y := old.Audit, next.Audit
	if x.Records-x.PendingRecords != y.Records-y.PendingRecords ||
		y.PendingRecords < x.PendingRecords+2 || y.PendingBytes < x.PendingBytes {
		return statecontrol.ErrRejected
	}
	added, size := y.PendingRecords-x.PendingRecords, y.PendingBytes-x.PendingBytes
	if size < added || size > added*durableaudit.MaxRecordBytes {
		return statecontrol.ErrRejected
	}
	principals := make(map[string]statecontrol.Principal)
	for _, p := range old.Principals {
		principals[p.ID] = p
	}
	if len(principals) != len(next.Principals) || reset && principals[a.BootstrapID].Kind != userKind {
		return statecontrol.ErrRejected
	}
	for _, p := range next.Principals {
		if !reflect.DeepEqual(principals[p.ID], p) {
			return statecontrol.ErrRejected
		}
	}
	if !endpointsMatch(old, next, reset) || !credentialsMatch(old, next, reset) {
		return statecontrol.ErrRejected
	}
	return nil
}

func endpointsMatch(old, next *snapshot, reset bool) bool {
	a, b := old.Endpoint, next.Endpoint
	if reset {
		if b.Lifetimes < a.Lifetimes+3 || b.Certificates < a.Certificates+2 {
			return false
		}
		for _, der := range [][]byte{b.CA, b.Leaf} {
			if bytes.Equal(der, a.CA) || bytes.Equal(der, a.Leaf) {
				return false
			}
		}
		for _, row := range b.Secrets {
			if old.records[row.RecordID] {
				return false
			}
		}
		return !bytes.Equal(b.CA, b.Leaf)
	}
	if a.Lifetimes != b.Lifetimes || a.Certificates != b.Certificates ||
		!bytes.Equal(a.CA, b.CA) || !bytes.Equal(a.Leaf, b.Leaf) {
		return false
	}
	for i, row := range b.Secrets {
		if row.RecordID != a.Secrets[i].RecordID {
			return false
		}
	}
	return true
}

func credentialsMatch(old, next *snapshot, reset bool) bool {
	// Match every retained key by ID, including already inactive keys.
	// Restore drops the bootstrap keys and every session, even expired ones.
	for id, k := range old.keys {
		if reset && (k.OwnerID == old.Control.BootstrapID || k.Kind == session) {
			if _, exists := next.keys[id]; exists {
				return false
			}
			continue
		}
		got, ok := next.keys[id]
		if !ok {
			return false
		}
		if reset {
			k.Status = "Inactive"
		}
		// Only the enclosing version and ciphertext can change on rewrap.
		k.Secret.Context.WrappingKey = got.Secret.Context.WrappingKey
		k.Secret.Bytes = nil
		got.Secret.Bytes = nil
		if !reflect.DeepEqual(k, got) {
			return false
		}
	}
	fresh := 0
	for id, k := range next.keys {
		if _, exists := old.keys[id]; exists {
			continue
		}
		if !reset || k.Kind != accessKey || k.OwnerID != old.Control.BootstrapID || k.Status != "Active" ||
			k.Generation <= old.Control.AllocationFloor || old.records[k.Secret.Context.Record] ||
			!ordered(old.Control.Watermark, k.Issued) {
			return false
		}
		fresh++
	}
	return !reset || fresh == 1
}
