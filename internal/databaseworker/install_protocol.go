// SPDX-License-Identifier: BSD-3-Clause
package databaseworker

import (
	"bytes"
	"context"
	"encoding/binary"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
	"io"
	"math"
	"time"
)

// InstallResult is one fixed installation classification, never a catalog,
// privilege or cleanup proof. Only the original parent may consume it once.
type InstallResult struct {
	Code   TransactionCode
	Commit statecontrol.CommitState
}

func (InstallResult) String() string     { return "[schema installation result redacted]" }
func (v InstallResult) GoString() string { return v.String() }
func validInstallResult(v InstallResult) bool {
	switch v.Code {
	case TransactionOK:
		return v.Commit == statecontrol.Committed
	case TransactionRejected:
		return v.Commit == statecontrol.RolledBack || v.Commit == statecontrol.NoCommitAttempt
	case TransactionUnknown:
		return v.Commit == statecontrol.CommitUnknown
	case TransactionCleanup:
		return v.Commit != statecontrol.Committed && v.Commit <= statecontrol.CommitUnknown
	case TransactionUnusable:
		return v.Commit == statecontrol.Committed
	}
	return false
}
func WriteInstallResult(w io.Writer, v InstallResult) error {
	if w == nil || !validInstallResult(v) {
		return ErrAdmission
	}
	return writeTransactionBytes(w, []byte{'A', 'E', 'I', 'S', 1, byte(v.Code), byte(v.Commit)})
}
func ReadInstallResult(r io.Reader) (InstallResult, error) {
	var b [7]byte
	if r == nil {
		return InstallResult{}, ErrAdmission
	}
	if _, e := io.ReadFull(r, b[:]); e != nil || !bytes.Equal(b[:5], []byte{'A', 'E', 'I', 'S', 1}) {
		return InstallResult{}, ErrAdmission
	}
	v := InstallResult{TransactionCode(b[5]), statecontrol.CommitState(b[6])}
	if !validInstallResult(v) {
		return InstallResult{}, ErrAdmission
	}
	return v, nil
}

// The original parent captures the one attempt wall BEFORE source/pipe guards.
// This field only tightens the original child lease, never supplies admission.
func WriteInstallRequest(w io.Writer, d time.Time) error {
	if w == nil || d.UnixNano() <= 0 || time.Until(d) <= 0 || time.Until(d) > 5*time.Second {
		return ErrAdmission
	}
	var b [9]byte
	b[0] = 'I'
	binary.BigEndian.PutUint64(b[1:], uint64(d.UnixNano()))
	return writeTransactionBytes(w, b[:])
}
func ReadInstallRequest(r io.Reader, ctx context.Context) (time.Time, error) {
	if r == nil || ctx == nil || ctx.Err() != nil {
		return time.Time{}, ErrAdmission
	}
	ceiling, ok := ctx.Deadline()
	var b [8]byte
	if !ok || ceiling.UnixNano() <= 0 {
		return time.Time{}, ErrAdmission
	}
	if _, e := io.ReadFull(r, b[:]); e != nil {
		return time.Time{}, ErrAdmission
	}
	raw := binary.BigEndian.Uint64(b[:])
	if raw < 1 || raw > math.MaxInt64 || raw > uint64(ceiling.UnixNano()) {
		return time.Time{}, ErrAdmission
	}
	d := ceiling.Add(time.Duration(int64(raw) - ceiling.UnixNano()))
	if time.Until(d) <= 0 || time.Until(d) > 5*time.Second {
		return time.Time{}, ErrAdmission
	}
	return d, nil
}
