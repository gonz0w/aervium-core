// SPDX-License-Identifier: BSD-3-Clause
package databaseworker

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"

	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

type ExportAction byte

const (
	CaptureExport ExportAction = iota + 1
	CheckpointExport
)

type ExportRequest struct {
	Action  ExportAction
	Binding statecontrol.Binding
}

func (ExportRequest) String() string     { return "[durable export request redacted]" }
func (v ExportRequest) GoString() string { return v.String() }
func validExportRequest(v ExportRequest) bool {
	if v.Action != CaptureExport && v.Action != CheckpointExport || v.Binding.Environment == ([16]byte{}) {
		return false
	}
	for _, b := range v.Binding.Account {
		if b < '0' || b > '9' {
			return false
		}
	}
	return true
}
func WriteExportRequest(w io.Writer, v ExportRequest) error {
	if w == nil || !validExportRequest(v) {
		return ErrAdmission
	}
	var b [35]byte
	copy(b[:6], []byte{'X', 'A', 'E', 'X', 'Q', 1})
	b[6] = byte(v.Action)
	copy(b[7:23], v.Binding.Environment[:])
	copy(b[23:], v.Binding.Account[:])
	return writeTransactionBytes(w, b[:])
}

// The fixed dispatcher has already consumed X.
func ReadExportRequest(r io.Reader) (ExportRequest, error) {
	var v ExportRequest
	var b [34]byte
	if r == nil {
		return v, ErrAdmission
	}
	if _, e := io.ReadFull(r, b[:]); e != nil || !bytes.Equal(b[:5], []byte{'A', 'E', 'X', 'Q', 1}) {
		return v, ErrAdmission
	}
	v.Action = ExportAction(b[5])
	copy(v.Binding.Environment[:], b[6:22])
	copy(v.Binding.Account[:], b[22:])
	if !validExportRequest(v) {
		return ExportRequest{}, ErrAdmission
	}
	return v, nil
}

type ExportCode byte

const (
	ExportCommitted ExportCode = iota + 1
	ExportRejected
	ExportUnknown
	ExportCleanup
	ExportUnusable
)

type ExportResult struct {
	Action ExportAction
	Code   ExportCode
	Commit statecontrol.CommitState
}

func (ExportResult) String() string     { return "[durable export result redacted]" }
func (v ExportResult) GoString() string { return v.String() }
func validExportResult(v ExportResult) bool {
	if v.Action != CaptureExport && v.Action != CheckpointExport {
		return false
	}
	switch v.Code {
	case ExportCommitted, ExportUnusable:
		return v.Commit == statecontrol.Committed
	case ExportUnknown:
		return v.Commit == statecontrol.CommitUnknown
	case ExportRejected, ExportCleanup:
		return v.Commit == statecontrol.NoCommitAttempt || v.Commit == statecontrol.RolledBack
	}
	return false
}
func WriteExportResult(w io.Writer, v ExportResult) error {
	if w == nil || !validExportResult(v) {
		return ErrAdmission
	}
	return writeTransactionBytes(w, []byte{'A', 'E', 'X', 'R', 1, byte(v.Action), byte(v.Code), byte(v.Commit)})
}
func ReadExportResult(r io.Reader, a ExportAction) (ExportResult, error) {
	var b [8]byte
	if r == nil {
		return ExportResult{}, ErrAdmission
	}
	if _, e := io.ReadFull(r, b[:]); e != nil || !bytes.Equal(b[:5], []byte{'A', 'E', 'X', 'R', 1}) {
		return ExportResult{}, ErrAdmission
	}
	v := ExportResult{Action: ExportAction(b[5]), Code: ExportCode(b[6]), Commit: statecontrol.CommitState(b[7])}
	if v.Action != a || !validExportResult(v) {
		return ExportResult{}, ErrAdmission
	}
	return v, nil
}

// Base64 JSON expansion plus fixed 64-row metadata is independently bounded
// below this fixed byte ceiling; canonical event bytes remain <=131072 total.
const MaxExportPayloadBytes = 262144

func exportBatchBytes(v statecontrol.ExportBatch) ([]byte, error) {
	if v.Validate() != nil {
		return nil, ErrAdmission
	}
	b, e := json.Marshal(v)
	if e != nil || len(b) < 1 || len(b) > MaxExportPayloadBytes {
		return nil, ErrAdmission
	}
	return b, nil
}
func WriteExportBatch(w io.Writer, v statecontrol.ExportBatch) error {
	b, e := exportBatchBytes(v)
	if w == nil || e != nil {
		return ErrAdmission
	}
	n := len(b)
	if n < 1 || n > MaxExportPayloadBytes {
		return ErrAdmission
	}
	var h [9]byte
	copy(h[:5], []byte{'A', 'E', 'X', 'B', 1})
	binary.BigEndian.PutUint32(h[5:], uint32(n))
	if writeTransactionBytes(w, h[:]) != nil {
		return ErrAdmission
	}
	return writeTransactionBytes(w, b)
}
func ReadExportBatch(r io.Reader) (statecontrol.ExportBatch, error) {
	var v statecontrol.ExportBatch
	var h [9]byte
	if r == nil {
		return v, ErrAdmission
	}
	if _, e := io.ReadFull(r, h[:]); e != nil || !bytes.Equal(h[:5], []byte{'A', 'E', 'X', 'B', 1}) {
		return v, ErrAdmission
	}
	n := binary.BigEndian.Uint32(h[5:])
	if n < 1 || n > MaxExportPayloadBytes {
		return v, ErrAdmission
	}
	b := make([]byte, int(n))
	if _, e := io.ReadFull(r, b); e != nil {
		return v, ErrAdmission
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&v) != nil {
		return statecontrol.ExportBatch{}, ErrAdmission
	}
	canonical, e := exportBatchBytes(v)
	if e != nil || !bytes.Equal(b, canonical) {
		return statecontrol.ExportBatch{}, ErrAdmission
	}
	return v, nil
}
