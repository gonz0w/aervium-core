// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

import (
	"bytes"
	"context"

	"github.com/gonz0w/aervium-core/internal/durableaudit"
	"github.com/gonz0w/aervium-core/internal/durableendpoint"
	"github.com/gonz0w/aervium-core/internal/secretformat"
)

func validateFresh(ctx context.Context, in FreshState, b Binding, key KeyLifetime, at UTC) (FreshState, durableendpoint.Snapshot, error) {
	reject := func() (FreshState, durableendpoint.Snapshot, error) {
		return FreshState{}, durableendpoint.Snapshot{}, ErrRejected
	}
	if !live(ctx) || in.Binding != b || in.Key != key || !validUTC(in.Created) || !beforeOrEqual(in.Created, at) || !freshAllocationValid(in) || len(in.Signing.Bytes) != 106 {
		return reject()
	}
	expected := in.Signing.Context
	if expected.Environment != secretformat.ID(b.Environment) || expected.Account != string(b.Account[:]) || expected.Record == (secretformat.ID{}) || expected.WrappingKey != secretformat.ID(key.ID) || expected.Purpose != secretformat.IAMSigning || !credentialEnvelope(in.Signing.Bytes, 1, key.ID) {
		return reject()
	}
	// Copy only after every variable field has an explicit cap; never marshal a
	// caller's unbounded packet to establish bounds or retain caller-owned slices.
	for i := range in.Certificates {
		if len(in.Certificates[i].DER) < 1 || len(in.Certificates[i].DER) > 8192 {
			return reject()
		}
	}
	for i := range in.EndpointSecrets {
		if len(in.EndpointSecrets[i].Envelope) > 4172 {
			return reject()
		}
	}
	for i := range in.Audit {
		if len(in.Audit[i].Canonical) < 1 || len(in.Audit[i].Canonical) > 2048 {
			return reject()
		}
	}
	owned := in
	owned.Signing.Bytes = bytes.Clone(in.Signing.Bytes)
	binding := durableendpoint.Binding{Environment: b.Environment, Account: string(b.Account[:])}
	active := in.Active
	if active.Binding != binding || active.CertificateContract != 1 || active.CursorContract != 1 || active.CAPurpose != 3 || active.LeafPurpose != 4 || active.CursorPurpose != 5 {
		return reject()
	}
	v, e := durableendpoint.New(ctx, active)
	if e != nil {
		return reject()
	}
	for i := range owned.EndpointLifetimes {
		row := owned.EndpointLifetimes[i]
		secret := owned.EndpointSecrets[i]
		if row.Binding != binding || int(row.Purpose) != i+3 || int(row.Slot) != i+1 || row.RecordID == [16]byte(expected.Record) || secret.Binding != binding || secret.RecordID != row.RecordID || secret.Purpose != row.Purpose || secret.Slot != 1 || secret.WrappingKeyID != key.ID || secret.EnvelopeContract != 1 || secret.PayloadContract != 1 || v.AddLifetime(row) != nil {
			return reject()
		}
		owned.EndpointSecrets[i].Envelope = bytes.Clone(secret.Envelope)
		if v.AddSecret(owned.EndpointSecrets[i]) != nil {
			return reject()
		}
	}
	for i := range owned.Certificates {
		row := owned.Certificates[i]
		owned.Certificates[i].DER = bytes.Clone(row.DER)
		row = owned.Certificates[i]
		if row.Binding != binding || row.RecordID != owned.EndpointLifetimes[i].RecordID || int(row.Purpose) != i+3 || row.IssuerID != active.CA || row.IssuerPurpose != 3 || row.Contract != 1 || !beforeOrEqual(UTC{Seconds: row.Issued.Seconds, Nanoseconds: row.Issued.Nanoseconds}, at) {
			return reject()
		}
		var issuer []byte
		if i == 1 {
			issuer = owned.Certificates[0].DER
		}
		if v.AddCertificate(row, issuer) != nil {
			return reject()
		}
	}
	snapshot, e := v.Finish()
	if e != nil || snapshot.CheckAt(durableendpoint.UTC{Seconds: at.Seconds, Nanoseconds: at.Nanoseconds}) != nil {
		return reject()
	}
	var size uint64
	for i := range owned.Audit {
		owned.Audit[i].Canonical = bytes.Clone(in.Audit[i].Canonical)
		size += uint64(len(owned.Audit[i].Canonical))
	}
	if validateFreshAudit(ctx, owned.Audit, b, in.Created, at, size) != nil {
		return reject()
	}
	return owned, snapshot, nil
}

func validateFreshAudit(ctx context.Context, rows [2]durableaudit.EventRow, b Binding, created, at UTC, size uint64) error {
	stream, e := durableaudit.NewStream(ctx, durableaudit.ExportState{Binding: durableaudit.Binding{Environment: b.Environment, Account: string(b.Account[:])}, Contract: 1, LastSequence: 2, ExportedThrough: 0, PendingRecords: 2, PendingBytes: size})
	if e != nil {
		return ErrRejected
	}
	for index, row := range rows {
		r, e := stream.AddEvent(row)
		if e != nil || (index == 0 && (r.Phase != "attempt" || r.Result != "attempt" || r.Code != "")) || (index == 1 && (r.Phase != "result" || r.Result != "success" || r.Code != "")) || r.Service != "operator" || r.Action != "Provision" || r.PrincipalID != "" || r.ResourceID != "" || !beforeOrEqual(UTC{Seconds: r.Time.Seconds, Nanoseconds: r.Time.Nanoseconds}, at) || !beforeOrEqual(created, UTC{Seconds: r.Time.Seconds, Nanoseconds: r.Time.Nanoseconds}) {
			return ErrRejected
		}
	}
	ids := [2][16]byte{rows[0].EventID, rows[1].EventID}
	if bytes.Compare(ids[0][:], ids[1][:]) > 0 {
		ids[0], ids[1] = ids[1], ids[0]
	}
	for _, id := range ids {
		if stream.AddEventID(id) != nil {
			return ErrRejected
		}
	}
	if _, e = stream.Finish(); e != nil || !live(ctx) {
		return ErrRejected
	}
	return nil
}

func freshAllocationValid(in FreshState) bool {
	return publicID(in.UserID, 1, in.UserGeneration) && publicID(in.AccessKeyID, 3, in.KeyGeneration) && in.KeyGeneration > in.UserGeneration && in.AllocationFloor >= in.KeyGeneration
}
