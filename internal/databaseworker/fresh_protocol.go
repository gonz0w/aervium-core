// SPDX-License-Identifier: BSD-3-Clause
package databaseworker

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"

	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

type FreshAction byte

const (
	BeginFresh FreshAction = iota + 1
	PrepareFresh
	CommitFresh
	AbortFresh
)

// Only the fixed initial bootstrap rows cross this private boundary. There is
// no SQL, role, plaintext, key material, clock permission or supplied native gate.
// The original child keeps its outer transaction across the staged exchange.
type FreshRequest struct {
	Action  FreshAction
	Binding statecontrol.Binding
	Key     statecontrol.KeyLifetime
	Time    statecontrol.UTC
	State   *statecontrol.FreshState
}

func (FreshRequest) String() string     { return "[fresh state request redacted]" }
func (v FreshRequest) GoString() string { return v.String() }

const MaxFreshPayloadBytes = 65536

func validFreshRequest(v FreshRequest) bool {
	if v.Binding.Environment == ([16]byte{}) {
		return false
	}
	for _, b := range v.Binding.Account {
		if b < '0' || b > '9' {
			return false
		}
	}
	switch v.Action {
	case BeginFresh:
		return v.Key.ID != ([16]byte{}) && v.Key.Slot >= 1 && v.Key.Slot <= 4096 && v.Time == (statecontrol.UTC{}) && v.State == nil
	case PrepareFresh:
		return v.Key == (statecontrol.KeyLifetime{}) && v.Time == (statecontrol.UTC{}) && v.State != nil && v.State.Binding == v.Binding && freshWireShape(v.State)
	case CommitFresh:
		return v.Key == (statecontrol.KeyLifetime{}) && v.State == nil && v.Time.Seconds >= 0 && v.Time.Seconds <= 253402300799 && v.Time.Nanoseconds >= 0 && v.Time.Nanoseconds <= 999999999
	case AbortFresh:
		return v.Key == (statecontrol.KeyLifetime{}) && v.Time == (statecontrol.UTC{}) && v.State == nil
	}
	return false
}

// Bound every variable-size field before encoding. Semantic/crypto admission
// belongs to the original locked state controller, not this transient codec.
func freshWireShape(s *statecontrol.FreshState) bool {
	if s == nil || len(s.UserID) > 21 || len(s.AccessKeyID) > 20 || len(s.Signing.Context.Account) > 12 || len(s.Signing.Bytes) > 4172 || len(s.Active.Binding.Account) > 12 {
		return false
	}
	for _, r := range s.EndpointLifetimes {
		if len(r.Binding.Account) > 12 {
			return false
		}
	}
	for _, r := range s.Certificates {
		if len(r.Binding.Account) > 12 || len(r.DER) > 8192 {
			return false
		}
	}
	for _, r := range s.EndpointSecrets {
		if len(r.Binding.Account) > 12 || len(r.Envelope) > 4172 {
			return false
		}
	}
	for _, r := range s.Audit {
		if len(r.Binding.Account) > 12 || len(r.Canonical) > 2048 {
			return false
		}
	}
	return true
}

func canonicalFresh(v FreshRequest) ([]byte, error) {
	if !validFreshRequest(v) {
		return nil, ErrAdmission
	}
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(v) != nil || out.Len() < 1 || out.Len() > MaxFreshPayloadBytes {
		return nil, ErrAdmission
	}
	return out.Bytes(), nil
}

// Includes the F command. The length is checked before allocation on receipt;
// canonical re-encoding also rejects duplicate/unknown fields and alternate JSON.
func WriteFreshRequest(w io.Writer, v FreshRequest) error {
	if w == nil {
		return ErrAdmission
	}
	body, e := canonicalFresh(v)
	if e != nil {
		return ErrAdmission
	}
	var header [11]byte
	copy(header[:6], []byte{'F', 'A', 'E', 'F', 'P', 1})
	header[6] = byte(v.Action)
	size := len(body)
	if size < 1 || size > MaxFreshPayloadBytes {
		return ErrAdmission
	}
	binary.BigEndian.PutUint32(header[7:11], uint32(size))
	if writeTransactionBytes(w, header[:]) != nil || writeTransactionBytes(w, body) != nil {
		return ErrAdmission
	}
	return nil
}

// The original command dispatcher has already consumed F.
func ReadFreshRequest(r io.Reader) (FreshRequest, error) {
	var v FreshRequest
	var header [10]byte
	if r == nil {
		return v, ErrAdmission
	}
	if _, e := io.ReadFull(r, header[:]); e != nil || !bytes.Equal(header[:5], []byte{'A', 'E', 'F', 'P', 1}) {
		return v, ErrAdmission
	}
	n := binary.BigEndian.Uint32(header[6:10])
	if n < 1 || n > MaxFreshPayloadBytes {
		return v, ErrAdmission
	}
	body := make([]byte, int(n))
	if _, e := io.ReadFull(r, body); e != nil {
		return v, ErrAdmission
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&v) != nil || byte(v.Action) != header[5] {
		return FreshRequest{}, ErrAdmission
	}
	canonical, e := canonicalFresh(v)
	if e != nil || !bytes.Equal(canonical, body) {
		return FreshRequest{}, ErrAdmission
	}
	return v, nil
}

type FreshCode byte

const (
	FreshStaged FreshCode = iota + 1
	FreshCommitted
	FreshAborted
	FreshRejected
	FreshUnknown
	FreshCleanup
	FreshUnusable
)

type FreshResult struct {
	Action FreshAction
	Code   FreshCode
	Commit statecontrol.CommitState
}

func validFreshResult(v FreshResult) bool {
	if v.Action < BeginFresh || v.Action > AbortFresh {
		return false
	}
	switch v.Code {
	case FreshStaged:
		return (v.Action == BeginFresh || v.Action == PrepareFresh) && v.Commit == statecontrol.NoCommitAttempt
	case FreshCommitted:
		return v.Action == CommitFresh && v.Commit == statecontrol.Committed
	case FreshAborted:
		return v.Action == AbortFresh && v.Commit == statecontrol.RolledBack
	case FreshRejected, FreshCleanup:
		return v.Commit == statecontrol.NoCommitAttempt || v.Commit == statecontrol.RolledBack
	case FreshUnknown:
		return v.Commit == statecontrol.CommitUnknown
	case FreshUnusable:
		return v.Commit == statecontrol.Committed
	}
	return false
}

func WriteFreshResult(w io.Writer, v FreshResult) error {
	if w == nil || !validFreshResult(v) {
		return ErrAdmission
	}
	b := []byte{'A', 'E', 'F', 'R', 1, byte(v.Action), byte(v.Code), byte(v.Commit)}
	return writeTransactionBytes(w, b)
}

func ReadFreshResult(r io.Reader, action FreshAction) (FreshResult, error) {
	var b [8]byte
	if r == nil {
		return FreshResult{}, ErrAdmission
	}
	if _, e := io.ReadFull(r, b[:]); e != nil || !bytes.Equal(b[:5], []byte{'A', 'E', 'F', 'R', 1}) || b[5] != byte(action) {
		return FreshResult{}, ErrAdmission
	}
	v := FreshResult{Action: FreshAction(b[5]), Code: FreshCode(b[6]), Commit: statecontrol.CommitState(b[7])}
	if !validFreshResult(v) {
		return FreshResult{}, ErrAdmission
	}
	return v, nil
}
