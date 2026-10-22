// SPDX-License-Identifier: BSD-3-Clause
package databaseworker

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"

	"github.com/gonz0w/aervium-core/internal/durableaudit"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

type ReadAction byte

const (
	BeginRead ReadAction = iota + 1
	LoadRead
	CompleteRead
	AbortRead
	BeginEndpoint
	LoadEndpoint
	CompleteEndpoint
)

type ReadRequest struct {
	Action  ReadAction
	Binding statecontrol.Binding
	Time    statecontrol.UTC
	Record  *durableaudit.Record
}

func (ReadRequest) String() string     { return "[runtime read request redacted]" }
func (v ReadRequest) GoString() string { return v.String() }

const MaxReadPayloadBytes = 4096

func validReadRequest(v ReadRequest) bool {
	if v.Binding.Environment == ([16]byte{}) {
		return false
	}
	for _, b := range v.Binding.Account {
		if b < '0' || b > '9' {
			return false
		}
	}
	switch v.Action {
	case BeginRead, AbortRead, BeginEndpoint, CompleteEndpoint:
		return v.Time == (statecontrol.UTC{}) && v.Record == nil
	case LoadRead, LoadEndpoint:
		return v.Record == nil && v.Time.Seconds >= 0 && v.Time.Seconds <= 253402300799 && v.Time.Nanoseconds >= 0 && v.Time.Nanoseconds <= 999999999
	case CompleteRead:
		if v.Record == nil || v.Time != (statecontrol.UTC{}) || v.Record.Binding != (durableaudit.Binding{Environment: v.Binding.Environment, Account: string(v.Binding.Account[:])}) || v.Record.Sequence != 0 {
			return false
		}
		r := *v.Record
		r.Sequence = 1
		_, e := durableaudit.Encode(r)
		return e == nil && r.Service == "sts" && r.Action == "GetCallerIdentity" && r.Phase == "result"
	}
	return false
}
func canonicalRead(v ReadRequest) ([]byte, error) {
	if !validReadRequest(v) {
		return nil, ErrAdmission
	}
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if e.Encode(v) != nil || b.Len() < 1 || b.Len() > MaxReadPayloadBytes {
		return nil, ErrAdmission
	}
	return b.Bytes(), nil
}
func WriteReadRequest(w io.Writer, v ReadRequest) error {
	b, e := canonicalRead(v)
	if w == nil || e != nil {
		return ErrAdmission
	}
	var h [10]byte
	copy(h[:6], []byte{'R', 'A', 'E', 'R', 'D', 1})
	n := len(b)
	if n < 1 || n > MaxReadPayloadBytes {
		return ErrAdmission
	}
	binary.BigEndian.PutUint32(h[6:], uint32(n))
	if writeTransactionBytes(w, h[:]) != nil || writeTransactionBytes(w, b) != nil {
		return ErrAdmission
	}
	return nil
}
func ReadReadRequest(r io.Reader) (ReadRequest, error) {
	var v ReadRequest
	var h [9]byte
	if r == nil {
		return v, ErrAdmission
	}
	if _, e := io.ReadFull(r, h[:]); e != nil || !bytes.Equal(h[:5], []byte{'A', 'E', 'R', 'D', 1}) {
		return v, ErrAdmission
	}
	n := binary.BigEndian.Uint32(h[5:])
	if n < 1 || n > MaxReadPayloadBytes {
		return v, ErrAdmission
	}
	b := make([]byte, int(n))
	if _, e := io.ReadFull(r, b); e != nil {
		return v, ErrAdmission
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&v) != nil {
		return ReadRequest{}, ErrAdmission
	}
	want, e := canonicalRead(v)
	if e != nil || !bytes.Equal(b, want) {
		return ReadRequest{}, ErrAdmission
	}
	return v, nil
}

// Staged is only a held transaction acknowledgment. Only ReadCommitted permits
// delivery; unknown/late/cleanup never acquire a fresh operation or connection.
type ReadCode byte

const (
	ReadStaged ReadCode = iota + 1
	ReadCommitted
	ReadAborted
	ReadRejected
	ReadUnknown
	ReadCleanup
	ReadUnusable
)

type ReadResult struct {
	Action ReadAction
	Code   ReadCode
	Commit statecontrol.CommitState
}

func validReadResult(v ReadResult) bool {
	if v.Action < BeginRead || v.Action > CompleteEndpoint {
		return false
	}
	switch v.Code {
	case ReadStaged:
		return (v.Action == BeginRead || v.Action == LoadRead || v.Action == BeginEndpoint || v.Action == LoadEndpoint) && v.Commit == statecontrol.NoCommitAttempt
	case ReadCommitted:
		return (v.Action == CompleteRead || v.Action == CompleteEndpoint) && v.Commit == statecontrol.Committed
	case ReadAborted:
		return v.Action == AbortRead && v.Commit == statecontrol.RolledBack
	case ReadRejected:
		return v.Commit == statecontrol.NoCommitAttempt || v.Commit == statecontrol.RolledBack
	case ReadUnknown:
		return v.Commit == statecontrol.CommitUnknown
	case ReadUnusable:
		return v.Commit == statecontrol.Committed
	case ReadCleanup:
		return v.Commit == statecontrol.NoCommitAttempt || v.Commit == statecontrol.RolledBack
	}
	return false
}
func WriteReadResult(w io.Writer, v ReadResult) error {
	if w == nil || !validReadResult(v) {
		return ErrAdmission
	}
	return writeTransactionBytes(w, []byte{'A', 'E', 'R', 'R', 1, byte(v.Action), byte(v.Code), byte(v.Commit)})
}
func ReadReadResult(r io.Reader, a ReadAction) (ReadResult, error) {
	var h [8]byte
	if r == nil {
		return ReadResult{}, ErrAdmission
	}
	if _, e := io.ReadFull(r, h[:]); e != nil || !bytes.Equal(h[:5], []byte{'A', 'E', 'R', 'R', 1}) {
		return ReadResult{}, ErrAdmission
	}
	v := ReadResult{ReadAction(h[5]), ReadCode(h[6]), statecontrol.CommitState(h[7])}
	if v.Action != a || !validReadResult(v) {
		return ReadResult{}, ErrAdmission
	}
	return v, nil
}
