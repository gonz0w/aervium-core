// SPDX-License-Identifier: BSD-3-Clause
package databaseworker

import (
	"bytes"
	"encoding/binary"
	"io"
	"time"
)

type ServiceAction byte

const (
	PromoteService    ServiceAction = 'P'
	BeginServiceEpoch ServiceAction = 'E'
	EndServiceEpoch   ServiceAction = 'J'
	StopService       ServiceAction = 'S'
)

// Scheduling metadata only. An epoch cannot create native/key/session authority.
type ServiceCommand struct {
	Action   ServiceAction
	Epoch    uint64
	Deadline time.Time
}

func validServiceCommand(v ServiceCommand) bool {
	switch v.Action {
	case PromoteService:
		return v.Epoch == 0 && v.Deadline.IsZero()
	case BeginServiceEpoch:
		return v.Epoch > 0 && serviceDeadline(v.Deadline)
	case EndServiceEpoch:
		return v.Epoch > 0 && v.Deadline.IsZero()
	case StopService:
		return v.Epoch == 0 && serviceDeadline(v.Deadline)
	}
	return false
}
func serviceDeadline(d time.Time) bool {
	n := d.UnixNano()
	return n > 0 && time.Unix(0, n).Equal(d) && time.Now().Before(d) && !d.After(time.Now().Add(5*time.Second))
}

func WriteServiceCommand(w io.Writer, v ServiceCommand) error {
	if w == nil || !validServiceCommand(v) {
		return ErrAdmission
	}
	var frame [17]byte
	frame[0] = byte(v.Action)
	n := 1
	if v.Action == BeginServiceEpoch || v.Action == EndServiceEpoch {
		binary.BigEndian.PutUint64(frame[n:n+8], v.Epoch)
		n += 8
	}
	if v.Action == BeginServiceEpoch || v.Action == StopService {
		ns := v.Deadline.UnixNano()
		if ns <= 0 {
			return ErrAdmission
		}
		binary.BigEndian.PutUint64(frame[n:n+8], uint64(ns))
		n += 8
	}
	return writeTransactionBytes(w, frame[:n])
}

// The original dispatcher already consumed the action byte.
func ReadServiceCommand(r io.Reader, action ServiceAction) (ServiceCommand, error) {
	v := ServiceCommand{Action: action}
	if r == nil {
		return ServiceCommand{}, ErrAdmission
	}
	var field [8]byte
	if action == BeginServiceEpoch || action == EndServiceEpoch {
		if _, e := io.ReadFull(r, field[:]); e != nil {
			return ServiceCommand{}, ErrAdmission
		}
		v.Epoch = binary.BigEndian.Uint64(field[:])
	}
	if action == BeginServiceEpoch || action == StopService {
		if _, e := io.ReadFull(r, field[:]); e != nil {
			return ServiceCommand{}, ErrAdmission
		}
		n := binary.BigEndian.Uint64(field[:])
		if n == 0 || n > 9223372036854775807 {
			return ServiceCommand{}, ErrAdmission
		}
		v.Deadline = time.Unix(0, int64(n))
	}
	if !validServiceCommand(v) {
		return ServiceCommand{}, ErrAdmission
	}
	return v, nil
}

func WriteServiceResponse(w io.Writer, action ServiceAction) error {
	if w == nil || action != PromoteService && action != BeginServiceEpoch && action != EndServiceEpoch && action != StopService {
		return ErrAdmission
	}
	return writeTransactionBytes(w, []byte{'A', 'E', 'S', 'P', 1, byte(action), 0, 0})
}
func ReadServiceResponse(r io.Reader, action ServiceAction) error {
	if r == nil || action != PromoteService && action != BeginServiceEpoch && action != EndServiceEpoch && action != StopService {
		return ErrAdmission
	}
	var b [8]byte
	if _, e := io.ReadFull(r, b[:]); e != nil || !bytes.Equal(b[:], []byte{'A', 'E', 'S', 'P', 1, byte(action), 0, 0}) {
		return ErrAdmission
	}
	return nil
}
