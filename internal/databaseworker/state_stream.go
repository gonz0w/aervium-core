// SPDX-License-Identifier: BSD-3-Clause
package databaseworker

import (
	"bytes"
	"encoding/binary"
	"io"

	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

// Exactly one control, <=200 principals, <=1200 credentials, one audit, one
// endpoint and one terminal count record. This is transient private IPC, not a
// persistent format, a native receipt or a transferable state authority.
const MaxHydrationRecords = 1404
const MaxHydrationBytes = 64 * 1024 * 1024

func writeHydratedState(out io.Writer, state *statecontrol.HydratedState) error {
	if out == nil || state == nil {
		return ErrAdmission
	}
	iterator := state.Iterator()
	total := 0
	ended := false
	for sequence := 0; sequence < MaxHydrationRecords; sequence++ {
		record, more, e := iterator.Next()
		if e != nil {
			return ErrAdmission
		}
		if !more {
			if ended {
				return nil
			}
			return ErrAdmission
		}
		size := len(record.Payload)
		if ended || record.Kind < statecontrol.StateControl || record.Kind > statecontrol.StateEnd || size < 1 || size > statecontrol.MaxStateRecordBytes || size > MaxHydrationBytes-total {
			return ErrAdmission
		}
		total += len(record.Payload)
		var header [16]byte
		copy(header[:5], []byte{'A', 'E', 'S', 'R', 1})
		binary.BigEndian.PutUint16(header[6:8], record.Kind)
		binary.BigEndian.PutUint32(header[8:12], uint32(sequence))
		binary.BigEndian.PutUint32(header[12:16], uint32(size))
		if writeTransactionBytes(out, header[:]) != nil || writeTransactionBytes(out, record.Payload) != nil {
			return ErrAdmission
		}
		ended = record.Kind == statecontrol.StateEnd
		if ended {
			_, more, e = iterator.Next()
			if e != nil || more {
				return ErrAdmission
			}
			return nil
		}
	}
	return ErrAdmission
}

// ReadHydratedState checks the length before allocation and decodes one typed
// canonical record at a time. Parent original custody/key/time admission still
// must authenticate the returned material; parsed bytes cannot enable a service.
func ReadHydratedState(input io.Reader) (statecontrol.HydratedState, error) {
	if input == nil {
		return statecontrol.HydratedState{}, ErrAdmission
	}
	assembler := statecontrol.NewStateAssembler()
	total := 0
	for sequence := 0; sequence < MaxHydrationRecords; sequence++ {
		var header [16]byte
		if _, e := io.ReadFull(input, header[:]); e != nil || !bytes.Equal(header[:5], []byte{'A', 'E', 'S', 'R', 1}) || header[5] != 0 || binary.BigEndian.Uint32(header[8:12]) != uint32(sequence) {
			return statecontrol.HydratedState{}, ErrAdmission
		}
		kind := binary.BigEndian.Uint16(header[6:8])
		n := binary.BigEndian.Uint32(header[12:16])
		if kind < statecontrol.StateControl || kind > statecontrol.StateEnd || n < 1 || n > statecontrol.MaxStateRecordBytes || uint64(n) > uint64(MaxHydrationBytes-total) {
			return statecontrol.HydratedState{}, ErrAdmission
		}
		body := make([]byte, int(n))
		if _, e := io.ReadFull(input, body); e != nil || assembler.Add(statecontrol.StateRecord{Kind: kind, Payload: body}) != nil {
			return statecontrol.HydratedState{}, ErrAdmission
		}
		total += len(body)
		if kind == statecontrol.StateEnd {
			state, e := assembler.Finish()
			if e != nil {
				return statecontrol.HydratedState{}, ErrAdmission
			}
			return state, nil
		}
	}
	return statecontrol.HydratedState{}, ErrAdmission
}
