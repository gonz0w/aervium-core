// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

import (
	"bytes"
	"github.com/gonz0w/aervium-core/internal/policy"
	"reflect"
)

// FreshReadbackMatches compares detached fixed bootstrap/material fields with
// the prepared packet. It does not establish COMMIT, original ownership, live
// time or publication authority. The original producer must separately bind
// its confirmed watermark and last reservation ordinal; streamed audit history
// is represented here only by its already validated summary counts/bytes.
func FreshReadbackMatches(state HydratedState, expected FreshState) bool {
	return freshReadbackMatches(state, expected)
}

// Full hydration validates all relations; this additionally binds its concrete
// persisted bootstrap/ciphertext to the exact prepared packet, catching fixed
// SQL binding/coercion mistakes rather than accepting another self-consistent
// state. It is not parent key/custody or independent registration provenance.
func freshReadbackMatches(state HydratedState, in FreshState) bool {
	control := state.Control
	if control.Binding != in.Binding || control.ActiveKey != in.Key || control.WrappingLifetimes != 1 || control.BootstrapID != in.UserID || control.BootstrapGeneration != in.UserGeneration || control.AllocationFloor != in.AllocationFloor || len(state.Principals) != 1 || len(state.Credentials) != 1 || state.Endpoint.Lifetimes != 3 || state.Endpoint.Certificates != 2 {
		return false
	}
	p := state.Principals[0]
	document, e := policy.Parse(freshBootstrapPolicy, string(in.Binding.Account[:]))
	if e != nil || p.ID != in.UserID || p.Kind != 1 || p.Generation != in.UserGeneration || p.Name != "bootstrap" || p.Path != "/" || p.ARN != "arn:aws:iam::"+string(in.Binding.Account[:])+":user/bootstrap" || p.Created != in.Created || p.Description != nil || p.MaxSessionSeconds != 0 || len(p.Trust.Statements) != 0 || len(p.Policies) != 1 || p.Policies[0].Name != "bootstrap-admin" || !reflect.DeepEqual(p.Policies[0].Document, document) {
		return false
	}
	c := state.Credentials[0]
	if c.ID != in.AccessKeyID || c.OwnerID != in.UserID || c.Kind != 3 || c.Generation != in.KeyGeneration || c.Status != "Active" || c.SessionName != "" || c.TokenHash != ([32]byte{}) || c.Issued != in.Created || c.Expires != (UTC{}) || c.Secret.Context != in.Signing.Context || !bytes.Equal(c.Secret.Bytes, in.Signing.Bytes) {
		return false
	}
	if !bytes.Equal(state.Endpoint.CA, in.Certificates[0].DER) || !bytes.Equal(state.Endpoint.Leaf, in.Certificates[1].DER) {
		return false
	}
	for i, a := range state.Endpoint.Secrets {
		b := in.EndpointSecrets[i]
		if a.Binding != b.Binding || a.RecordID != b.RecordID || a.Purpose != b.Purpose || a.Slot != b.Slot || a.WrappingKeyID != b.WrappingKeyID || a.EnvelopeContract != b.EnvelopeContract || a.PayloadContract != b.PayloadContract || !bytes.Equal(a.Envelope, b.Envelope) {
			return false
		}
	}
	size := uint64(len(in.Audit[0].Canonical) + len(in.Audit[1].Canonical))
	return state.Audit.Records == 2 && state.Audit.PendingRecords == 2 && state.Audit.PendingBytes == size
}
