// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

import (
	"bytes"
	"context"
	"strconv"

	"github.com/gonz0w/aervium-core/internal/durableendpoint"
)

func (h *hydration) endpoint(ctx context.Context) error {
	rows, e := h.c.read(ctx, qEndpointActive, 'T')
	if e != nil || len(rows) != 1 || !h.c.bound(rows[0]) {
		return ErrRejected
	}
	r := rows[0]
	ca, a := id16(r[4])
	leaf, b := id16(r[6])
	cursor, c := id16(r[8])
	if !a || !b || !c || string(r[2]) != "1" || string(r[3]) != "1" || string(r[5]) != "3" || string(r[7]) != "4" || string(r[9]) != "5" {
		return ErrRejected
	}
	binding := durableendpoint.Binding{Environment: h.c.binding.Environment, Account: string(h.c.binding.Account[:])}
	validator, e := durableendpoint.New(ctx, durableendpoint.ActiveRow{Binding: binding, CertificateContract: 1, CursorContract: 1, CA: ca, Leaf: leaf, Cursor: cursor, CAPurpose: 3, LeafPurpose: 4, CursorPurpose: 5})
	if e != nil {
		return ErrRejected
	}
	var slot uint64
	for {
		rows, e = h.c.read(ctx, qEndpointLifetimes, 'T', h.args(int32(slot))...)
		if e != nil {
			return e
		}
		if len(rows) == 0 {
			break
		}
		for _, r = range rows {
			id, a := id16(r[2])
			purpose, b := decimal(r[3], 5)
			s, c := decimal(r[4], 4096)
			if !h.c.bound(r) || !a || !b || purpose < 3 || purpose > 5 || !c || s > 4096 || s <= slot || h.secretIDs[id] || validator.AddLifetime(durableendpoint.LifetimeRow{Binding: binding, RecordID: id, Purpose: uint16(purpose), Slot: uint16(s)}) != nil {
				return ErrRejected
			}
			h.secretIDs[id] = true
			slot = s
		}
	}
	for _, purpose := range []uint16{3, 4} {
		var after [16]byte
		for {
			rows, e = h.c.read(ctx, qCertificates, 'T', h.args(int32(purpose), after[:])...)
			if e != nil {
				return e
			}
			if len(rows) == 0 {
				break
			}
			for _, r = range rows {
				id, a := id16(r[2])
				issuer, b := id16(r[4])
				der, c := boundedBytes(r[7], 8192)
				digest, d := bytea(r[8], 32)
				serial, f := id16(r[9])
				issued, g := utcAt(r, 10)
				before, i := decimal(r[12], 253402300799)
				end, j := decimal(r[13], 253402300799)
				if !h.c.bound(r) || !a || bytes.Compare(id[:], after[:]) <= 0 || !b || string(r[3]) != strconv.Itoa(int(purpose)) || string(r[5]) != "3" || string(r[6]) != "1" || !c || !d || !f || g != nil || !beforeOrEqual(issued, h.state.Control.Watermark) || !i || before > 253402300799 || !j || end > 253402300799 {
					return ErrRejected
				}
				var hash [32]byte
				copy(hash[:], digest)
				row := durableendpoint.CertificateRow{Binding: binding, RecordID: id, IssuerID: issuer, Purpose: uint16(purpose), IssuerPurpose: 3, Contract: 1, DER: der, Digest: hash, Serial: serial, Issued: durableendpoint.UTC{Seconds: issued.Seconds, Nanoseconds: issued.Nanoseconds}, NotBeforeSeconds: int64(before), NotAfterSeconds: int64(end)}
				var issuerDER []byte
				if purpose == 4 {
					original, e := h.c.read(ctx, qIssuerCertificate, 'T', h.args(issuer[:])...)
					if e != nil || len(original) != 1 {
						return ErrRejected
					}
					var ok bool
					issuerDER, ok = boundedBytes(original[0][0], 8192)
					if !ok {
						return ErrRejected
					}
				}
				if validator.AddCertificate(row, issuerDER) != nil {
					return ErrRejected
				}
				after = id
			}
		}
	}
	var after [16]byte
	for {
		rows, e = h.c.read(ctx, qEndpointSecrets, 'T', h.args(after[:])...)
		if e != nil {
			return e
		}
		if len(rows) == 0 {
			break
		}
		for _, r = range rows {
			id, a := id16(r[2])
			purpose, b := decimal(r[3], 5)
			s, c := decimal(r[4], 2)
			key, d := id16(r[5])
			env, f := boundedBytes(r[8], 4172)
			if !h.c.bound(r) || !a || bytes.Compare(id[:], after[:]) <= 0 || !b || purpose < 3 || purpose > 5 || !c || s > 2 || s == 0 || !d || !h.keys[key] || string(r[6]) != "1" || string(r[7]) != "1" || !f || validator.AddSecret(durableendpoint.SecretRow{Binding: binding, RecordID: id, Purpose: uint16(purpose), Slot: uint16(s), WrappingKeyID: key, EnvelopeContract: 1, PayloadContract: 1, Envelope: env}) != nil {
				return ErrRejected
			}
			after = id
		}
	}
	snapshot, e := validator.Finish()
	if e != nil {
		return ErrRejected
	}
	secrets, e := snapshot.Secrets()
	if e != nil {
		return ErrRejected
	}
	caDER, leafDER, e := snapshot.Certificates()
	if e != nil {
		return ErrRejected
	}
	lifetimes, certificates := snapshot.Counts()
	h.state.Endpoint = EndpointMaterial{Secrets: secrets, CA: caDER, Leaf: leafDER, Lifetimes: lifetimes, Certificates: certificates}
	return nil
}
