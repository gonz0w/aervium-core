// SPDX-License-Identifier: BSD-3-Clause
package databaseworker

import (
	"bytes"
	"encoding/binary"
	"io"

	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

type TransactionAction byte

const (
	RegisterFresh TransactionAction = iota + 1
	AdvanceTime
	ReserveAttempt
	LoadState
	DiscoverState
	InspectFresh
)

// TransactionRequest contains comparison metadata only. There is no SQL, role,
// key material, plaintext, caller-selected quota or catalog-admission flag.
type TransactionRequest struct {
	Action  TransactionAction
	Binding statecontrol.Binding
	Key     statecontrol.KeyLifetime
	Time    statecontrol.UTC
}

func (TransactionRequest) String() string     { return "[database transaction request redacted]" }
func (v TransactionRequest) GoString() string { return v.String() }

func transactionSize(action TransactionAction) int {
	switch action {
	case RegisterFresh:
		return 58
	case AdvanceTime:
		return 40
	case ReserveAttempt:
		return 44
	case LoadState, DiscoverState, InspectFresh:
		return 28
	default:
		return 0
	}
}
func validTransaction(v TransactionRequest) bool {
	if transactionSize(v.Action) == 0 || (v.Action != DiscoverState && v.Binding.Environment == ([16]byte{})) || (v.Action == DiscoverState && v.Binding.Environment != ([16]byte{})) {
		return false
	}
	for _, b := range v.Binding.Account {
		if b < '0' || b > '9' {
			return false
		}
	}
	validTime := v.Time.Seconds >= 0 && v.Time.Seconds <= 253402300799 && v.Time.Nanoseconds >= 0 && v.Time.Nanoseconds <= 999999999
	switch v.Action {
	case RegisterFresh:
		return v.Key.ID != ([16]byte{}) && v.Key.Slot >= 1 && v.Key.Slot <= 4096 && validTime
	case AdvanceTime:
		return v.Key == (statecontrol.KeyLifetime{}) && validTime
	case ReserveAttempt:
		return v.Key.ID != ([16]byte{}) && v.Key.Slot == 0 && v.Time == (statecontrol.UTC{})
	case LoadState, DiscoverState, InspectFresh:
		return v.Key == (statecontrol.KeyLifetime{}) && v.Time == (statecontrol.UTC{})
	}
	return false
}

// WriteTransactionRequest includes the T command. ReadTransactionRequest is
// called only after the child consumes that command. Fixed lengths avoid a
// hostile length-driven allocation and require unused fields to remain absent.
func WriteTransactionRequest(w io.Writer, v TransactionRequest) error {
	if w == nil || !validTransaction(v) {
		return ErrAdmission
	}
	var frame [67]byte
	n := transactionSize(v.Action)
	copy(frame[:5], []byte{'T', 'A', 'E', 'T', 'X'})
	frame[5] = 1
	frame[6] = byte(v.Action)
	copy(frame[7:23], v.Binding.Environment[:])
	copy(frame[23:35], v.Binding.Account[:])
	tail := frame[35:]
	if v.Action == RegisterFresh || v.Action == ReserveAttempt {
		copy(tail[:16], v.Key.ID[:])
		tail = tail[16:]
	}
	if v.Action == RegisterFresh {
		binary.BigEndian.PutUint16(tail[:2], v.Key.Slot)
		tail = tail[2:]
	}
	if v.Action == RegisterFresh || v.Action == AdvanceTime {
		if !writeTransactionUTC(tail, v.Time) {
			return ErrAdmission
		}
	}
	return writeTransactionBytes(w, frame[:7+n])
}
func ReadTransactionRequest(r io.Reader) (TransactionRequest, error) {
	var v TransactionRequest
	var header [6]byte
	if r == nil {
		return v, ErrAdmission
	}
	if _, e := io.ReadFull(r, header[:]); e != nil || !bytes.Equal(header[:5], []byte{'A', 'E', 'T', 'X', 1}) {
		return v, ErrAdmission
	}
	v.Action = TransactionAction(header[5])
	n := transactionSize(v.Action)
	if n == 0 {
		return TransactionRequest{}, ErrAdmission
	}
	var body [58]byte
	if _, e := io.ReadFull(r, body[:n]); e != nil {
		return TransactionRequest{}, ErrAdmission
	}
	copy(v.Binding.Environment[:], body[:16])
	copy(v.Binding.Account[:], body[16:28])
	tail := body[28:n]
	if v.Action == RegisterFresh || v.Action == ReserveAttempt {
		copy(v.Key.ID[:], tail[:16])
		tail = tail[16:]
	}
	if v.Action == RegisterFresh {
		v.Key.Slot = binary.BigEndian.Uint16(tail[:2])
		tail = tail[2:]
	}
	if v.Action == RegisterFresh || v.Action == AdvanceTime {
		seconds := binary.BigEndian.Uint64(tail[:8])
		nanos := binary.BigEndian.Uint32(tail[8:12])
		if seconds > 253402300799 || nanos > 999999999 {
			return TransactionRequest{}, ErrAdmission
		}
		v.Time = statecontrol.UTC{Seconds: int64(seconds), Nanoseconds: int32(nanos)}
	}
	if !validTransaction(v) {
		return TransactionRequest{}, ErrAdmission
	}
	return v, nil
}

type TransactionCode byte

const (
	TransactionOK TransactionCode = iota + 1
	TransactionRejected
	TransactionUnknown
	TransactionCleanup
	TransactionUnusable
)

type TransactionResult struct {
	Action  TransactionAction
	Code    TransactionCode
	Commit  statecontrol.CommitState
	Time    statecontrol.UTC
	Ordinal uint32
	Binding statecontrol.Binding
}

func (TransactionResult) String() string     { return "[database transaction result redacted]" }
func (v TransactionResult) GoString() string { return v.String() }
func validTransactionResult(v TransactionResult) bool {
	if transactionSize(v.Action) == 0 || v.Code < TransactionOK || v.Code > TransactionUnusable || v.Commit > statecontrol.CommitUnknown {
		return false
	}
	if v.Code == TransactionOK {
		if v.Commit != statecontrol.Committed {
			return false
		}
		if v.Action == DiscoverState {
			if v.Ordinal != 0 || v.Time != (statecontrol.UTC{}) || v.Binding.Environment == ([16]byte{}) {
				return false
			}
			for _, b := range v.Binding.Account {
				if b < '0' || b > '9' {
					return false
				}
			}
			return true
		}
		if v.Binding != (statecontrol.Binding{}) {
			return false
		}
		if v.Action == AdvanceTime {
			return v.Ordinal == 0 && v.Time.Seconds >= 0 && v.Time.Seconds <= 253402300799 && v.Time.Nanoseconds >= 0 && v.Time.Nanoseconds <= 999999999
		}
		if v.Action == ReserveAttempt {
			return v.Time == (statecontrol.UTC{}) && v.Ordinal >= 1 && v.Ordinal <= 16777216
		}
		return v.Ordinal == 0 && v.Time == (statecontrol.UTC{})
	}
	if v.Ordinal != 0 || v.Time != (statecontrol.UTC{}) || v.Binding != (statecontrol.Binding{}) {
		return false
	}
	switch v.Code {
	case TransactionRejected:
		return v.Commit == statecontrol.NoCommitAttempt || v.Commit == statecontrol.RolledBack
	case TransactionUnknown:
		return v.Commit == statecontrol.CommitUnknown
	case TransactionCleanup:
		return v.Commit == statecontrol.NoCommitAttempt || v.Commit == statecontrol.RolledBack
	case TransactionUnusable:
		return v.Commit == statecontrol.Committed
	}
	return false
}
func WriteTransactionResult(w io.Writer, v TransactionResult) error {
	if w == nil || !validTransactionResult(v) {
		return ErrAdmission
	}
	var b [36]byte
	copy(b[:5], []byte{'A', 'E', 'T', 'R', 1})
	b[5], b[6], b[7] = byte(v.Action), byte(v.Code), byte(v.Commit)
	n := 8
	if v.Code == TransactionOK && v.Action == AdvanceTime {
		if !writeTransactionUTC(b[8:20], v.Time) {
			return ErrAdmission
		}
		n = 20
	}
	if v.Code == TransactionOK && v.Action == ReserveAttempt {
		binary.BigEndian.PutUint32(b[8:12], v.Ordinal)
		n = 12
	}
	if v.Code == TransactionOK && v.Action == DiscoverState {
		copy(b[8:24], v.Binding.Environment[:])
		copy(b[24:36], v.Binding.Account[:])
		n = 36
	}
	return writeTransactionBytes(w, b[:n])
}

func writeTransactionUTC(out []byte, v statecontrol.UTC) bool {
	seconds, nanos := v.Seconds, v.Nanoseconds
	if len(out) < 12 || seconds < 0 || seconds > 253402300799 || nanos < 0 || nanos > 999999999 {
		return false
	}
	binary.BigEndian.PutUint64(out[:8], uint64(seconds))
	binary.BigEndian.PutUint32(out[8:12], uint32(nanos))
	return true
}
func ReadTransactionResult(r io.Reader, action TransactionAction) (TransactionResult, error) {
	var v TransactionResult
	var b [36]byte
	if r == nil {
		return v, ErrAdmission
	}
	if _, e := io.ReadFull(r, b[:8]); e != nil || !bytes.Equal(b[:5], []byte{'A', 'E', 'T', 'R', 1}) {
		return v, ErrAdmission
	}
	v.Action, v.Code, v.Commit = TransactionAction(b[5]), TransactionCode(b[6]), statecontrol.CommitState(b[7])
	if v.Action != action {
		return TransactionResult{}, ErrAdmission
	}
	if v.Code == TransactionOK && action == AdvanceTime {
		if _, e := io.ReadFull(r, b[8:20]); e != nil {
			return TransactionResult{}, ErrAdmission
		}
		s, n := binary.BigEndian.Uint64(b[8:16]), binary.BigEndian.Uint32(b[16:20])
		if s > 253402300799 || n > 999999999 {
			return TransactionResult{}, ErrAdmission
		}
		v.Time = statecontrol.UTC{Seconds: int64(s), Nanoseconds: int32(n)}
	}
	if v.Code == TransactionOK && action == ReserveAttempt {
		if _, e := io.ReadFull(r, b[8:12]); e != nil {
			return TransactionResult{}, ErrAdmission
		}
		v.Ordinal = binary.BigEndian.Uint32(b[8:12])
	}
	if v.Code == TransactionOK && action == DiscoverState {
		if _, e := io.ReadFull(r, b[8:36]); e != nil {
			return TransactionResult{}, ErrAdmission
		}
		copy(v.Binding.Environment[:], b[8:24])
		copy(v.Binding.Account[:], b[24:36])
	}
	if !validTransactionResult(v) {
		return TransactionResult{}, ErrAdmission
	}
	return v, nil
}
func writeTransactionBytes(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, e := w.Write(b)
		if n < 0 || n > len(b) || e != nil || n == 0 {
			return ErrAdmission
		}
		b = b[n:]
	}
	return nil
}
