// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

import (
	"bytes"
	"context"
	"encoding/binary"
	"strconv"

	"github.com/gonz0w/aervium-core/internal/secretformat"
)

func (h *hydration) liveCredentials(ctx context.Context) error {
	var kind uint64
	cursor := ""
	slots := make(map[string]map[uint64]bool)
	sessionSlots := make(map[uint64]bool)
	iamCount, stsCount := 0, 0
	for {
		rows, e := h.c.read(ctx, qCredentials, 'T', h.args(int32(kind), cursor)...)
		if e != nil {
			return e
		}
		if len(rows) == 0 {
			break
		}
		for _, r := range rows {
			id, owner := string(r[2]), string(r[4])
			k, a := decimal(r[3], 4)
			okind, b := decimal(r[5], 2)
			slot, c := decimal(r[6], 1000)
			l, found := h.objects[id]
			pi, liveOwner := h.principals[owner]
			if !h.c.bound(r) || !a || k < 3 || k > 4 || !b || okind > 2 || !c || slot == 0 || slot > 1000 || k < kind || k == kind && id <= cursor || !found || l.kind != uint16(k) || !liveOwner || h.state.Principals[pi].Kind != uint16(okind) {
				return ErrRejected
			}
			if _, exists := h.credentials[id]; exists {
				return ErrRejected
			}
			v := Credential{ID: id, OwnerID: owner, Kind: uint16(k), Generation: l.generation}
			v.Issued, e = utcAt(r, 10)
			if e != nil || !beforeOrEqual(v.Issued, h.state.Control.Watermark) {
				return ErrRejected
			}
			if k == 3 {
				if okind != 1 || slot > 2 || r[7] == nil || (string(r[7]) != "Active" && string(r[7]) != "Inactive") || r[8] != nil || r[9] != nil || r[12] != nil || r[13] != nil {
					return ErrRejected
				}
				v.Status = string(r[7])
				if slots[owner] == nil {
					slots[owner] = make(map[uint64]bool)
				}
				if slots[owner][slot] {
					return ErrRejected
				}
				slots[owner][slot] = true
				iamCount++
				if iamCount > 200 {
					return ErrRejected
				}
			} else {
				if okind != 2 || r[7] != nil || !nameOK(string(r[8]), 2, 64) || sessionSlots[slot] {
					return ErrRejected
				}
				sessionSlots[slot] = true
				v.SessionName = string(r[8])
				token, ok := bytea(r[9], 32)
				if !ok {
					return ErrRejected
				}
				copy(v.TokenHash[:], token)
				v.Expires, e = utcAt(r, 12)
				if e != nil || v.Expires.Nanoseconds != v.Issued.Nanoseconds || v.Expires.Seconds-v.Issued.Seconds < 900 || v.Expires.Seconds-v.Issued.Seconds > 43200 || v.Expires.Seconds-v.Issued.Seconds > int64(h.state.Principals[pi].MaxSessionSeconds) {
					return ErrRejected
				}
				stsCount++
				if stsCount > 1000 {
					return ErrRejected
				}
			}
			if h.credentialSlots == nil {
				h.credentialSlots = make(map[string]uint16)
			}
			h.credentialSlots[id] = uint16(slot)
			h.credentials[id] = len(h.state.Credentials)
			h.state.Credentials = append(h.state.Credentials, v)
			kind, cursor = k, id
		}
	}
	return nil
}
func (h *hydration) secrets(ctx context.Context) error {
	cursor := ""
	seen := make(map[string]bool)
	for {
		rows, e := h.c.read(ctx, qSecrets, 'T', h.args(cursor)...)
		if e != nil {
			return e
		}
		if len(rows) == 0 {
			break
		}
		for _, r := range rows {
			id := string(r[2])
			index, exists := h.credentials[id]
			if !h.c.bound(r) || !exists || seen[id] || id <= cursor {
				return ErrRejected
			}
			v := &h.state.Credentials[index]
			record, a := id16(r[4])
			purpose, b := decimal(r[5], 2)
			key, d := id16(r[6])
			envelope, f := bytea(r[9], 106)
			if !a || record != h.objects[id].secret || !b || purpose > 2 || purpose != uint64(v.Kind-2) || string(r[3]) != strconv.Itoa(int(v.Kind)) || !d || !h.keys[key] || string(r[7]) != "1" || string(r[8]) != "1" || !f || !credentialEnvelope(envelope, byte(purpose), key) {
				return ErrRejected
			}
			v.Secret = SealedRecord{Context: secretformat.Context{Environment: secretformat.ID(h.c.binding.Environment), Account: string(h.c.binding.Account[:]), Record: secretformat.ID(record), WrappingKey: secretformat.ID(key), Purpose: secretformat.Purpose(purpose)}, Bytes: envelope}
			seen[id] = true
			cursor = id
		}
	}
	if len(seen) != len(h.credentials) {
		return ErrRejected
	}
	return nil
}
func credentialEnvelope(b []byte, purpose byte, key [16]byte) bool {
	return len(b) == 106 && bytes.Equal(b[:8], []byte("AERVSEC\x00")) && binary.BigEndian.Uint16(b[8:10]) == 1 && b[10] == 1 && b[11] == purpose && bytes.Equal(b[12:28], key[:]) && binary.BigEndian.Uint32(b[28:32]) == 74
}
