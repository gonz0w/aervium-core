// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"sync"

	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/durableendpoint"
	"github.com/gonz0w/aervium-core/internal/secretformat"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

var errProvisionMaterial = errors.New("provision material rejected; original attempt cannot be retried")

// Parent-private material, never a custody, COMMIT, time or Seal capability.
// The original root producer alone sequences its three one-attempt phases.
type provisionMaterial struct {
	mu                                                sync.Mutex
	ctx                                               context.Context
	account                                           [12]byte
	environment, wrappingID                           [16]byte
	wrapping                                          [32]byte
	ring                                              *secretformat.KeyRing
	bootstrapState                                    statecontrol.FreshState
	plaintextFrames                                   [4][]byte
	signingRecordID                                   [16]byte
	endpointIDs                                       [3][16]byte
	signingRaw                                        [30]byte
	requestID                                         [16]byte
	auditEventIDs                                     [2][16]byte
	wrappingEntered, bootstrapEntered, failed, closed bool
}

func (*provisionMaterial) String() string     { return "[provision material redacted]" }
func (m *provisionMaterial) GoString() string { return m.String() }

// The compiled null gate refuses BEFORE random reads or credential operations.
// Account metadata comes from the original retained configuration, not a new
// product override. Environment is generated before read-only InspectFresh;
// wrapping/key material remains absent until the later explicit phase.
func newProvisionMaterial(ctx context.Context, account [12]byte) (*provisionMaterial, error) {
	if !databaseworker.DurableActivationAvailable() || databaseAdmission(ctx, nil) != nil || !provisionAccount(account) {
		return nil, errProvisionMaterial
	}
	m := &provisionMaterial{ctx: ctx, account: account}
	work, cancel := context.WithTimeout(ctx, installerIdentityBudget)
	defer cancel()
	if !provisionFill(work, m.environment[:]) || m.environment == ([16]byte{}) {
		m.close()
		return nil, errProvisionMaterial
	}
	return m, nil
}
func provisionAccount(account [12]byte) bool {
	for _, b := range account {
		if b < '0' || b > '9' {
			return false
		}
	}
	return true
}
func provisionFill(ctx context.Context, b []byte) bool {
	if !helperLive(ctx) {
		return false
	}
	n, e := rand.Read(b)
	return e == nil && n == len(b) && helperLive(ctx)
}
func provisionDistinct(ids ...[16]byte) bool {
	for i, a := range ids {
		if a == ([16]byte{}) {
			return false
		}
		for _, b := range ids[:i] {
			if a == b {
				return false
			}
		}
	}
	return true
}

func (m *provisionMaterial) generateWrapping(ctx context.Context) error {
	if m == nil {
		return errProvisionMaterial
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.failed || m.wrappingEntered || m.bootstrapEntered || ctx != m.ctx || !helperLive(ctx) || m.environment == ([16]byte{}) || !provisionAccount(m.account) {
		return errProvisionMaterial
	}
	m.wrappingEntered = true
	work, cancel := context.WithTimeout(ctx, installerIdentityBudget)
	defer cancel()
	if !provisionFill(work, m.wrappingID[:]) || !provisionDistinct(m.environment, m.wrappingID) || !provisionFill(work, m.wrapping[:]) || m.wrapping == ([32]byte{}) {
		return m.rejectLocked()
	}
	// Canonical public format serializer/parser is reused; no separate key-ring
	// grammar or exported raw-key constructor is introduced.
	encoded := []byte(`{"format":"aervium-wrapping-keys","version":1,"keys":[{"id":"` + hex.EncodeToString(m.wrappingID[:]) + `","key":"` + base64.RawURLEncoding.EncodeToString(m.wrapping[:]) + `"}]}` + "\n")
	defer clear(encoded)
	if !helperLive(work) {
		return m.rejectLocked()
	}
	var e error
	m.ring, e = secretformat.ParseKeyRing(encoded)
	if e != nil || !helperLive(work) {
		return m.rejectLocked()
	}
	return nil
}

// Called only after the original positive registration and BeginFresh. Supplied
// UTC is detached metadata from the original independently confirmed time owner;
// it does not authorize generation, private use, Seal or SQL by itself.
func (m *provisionMaterial) bootstrap(ctx context.Context, at statecontrol.UTC) error {
	if m == nil {
		return errProvisionMaterial
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.failed || m.bootstrapEntered || !m.wrappingEntered || m.ring == nil || ctx != m.ctx || !helperLive(ctx) || !provisionAccount(m.account) {
		return errProvisionMaterial
	}
	if _, _, e := provisionCertificateTimes(at); e != nil {
		return m.rejectLocked()
	}
	m.bootstrapEntered = true
	work, cancel := context.WithTimeout(ctx, installerIdentityBudget)
	defer cancel()
	var userRaw [11]byte
	var accessRaw [10]byte
	defer clear(userRaw[:])
	defer clear(accessRaw[:])
	if !provisionFill(work, userRaw[:]) || !provisionFill(work, accessRaw[:]) || !provisionFill(work, m.signingRaw[:]) {
		return m.rejectLocked()
	}
	binary.BigEndian.PutUint64(userRaw[:8], 1)
	ids := []*[16]byte{&m.signingRecordID, &m.endpointIDs[0], &m.endpointIDs[1], &m.endpointIDs[2], &m.requestID, &m.auditEventIDs[0], &m.auditEventIDs[1]}
	all := [][16]byte{m.environment, m.wrappingID}
	for _, id := range ids {
		if !provisionFill(work, id[:]) {
			return m.rejectLocked()
		}
		all = append(all, *id)
	}
	if !provisionDistinct(all...) {
		return m.rejectLocked()
	}
	binding := statecontrol.Binding{Environment: m.environment, Account: m.account}
	m.bootstrapState = statecontrol.FreshState{Binding: binding, Key: statecontrol.KeyLifetime{ID: m.wrappingID, Slot: 1}, UserID: "AIDA" + base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(userRaw[:])[:17], AccessKeyID: "AKIA" + base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(accessRaw[:]), UserGeneration: 1, KeyGeneration: 2, AllocationFloor: 2, Created: at}
	m.bootstrapState.Signing.Context = secretformat.Context{Environment: secretformat.ID(m.environment), Account: string(m.account[:]), Record: secretformat.ID(m.signingRecordID), WrappingKey: secretformat.ID(m.wrappingID), Purpose: secretformat.IAMSigning}
	endpointBinding := durableendpoint.Binding{Environment: m.environment, Account: string(m.account[:])}
	for i, id := range m.endpointIDs {
		purpose := uint16(i + 3)
		m.bootstrapState.EndpointLifetimes[i] = durableendpoint.LifetimeRow{Binding: endpointBinding, RecordID: id, Purpose: purpose, Slot: uint16(i + 1)}
		m.bootstrapState.EndpointSecrets[i] = durableendpoint.SecretRow{Binding: endpointBinding, RecordID: id, WrappingKeyID: m.wrappingID, Purpose: purpose, Slot: 1, EnvelopeContract: 1, PayloadContract: 1}
	}
	m.bootstrapState.Active = durableendpoint.ActiveRow{Binding: endpointBinding, CertificateContract: 1, CursorContract: 1, CA: m.endpointIDs[0], Leaf: m.endpointIDs[1], Cursor: m.endpointIDs[2], CAPurpose: 3, LeafPurpose: 4, CursorPurpose: 5}
	if !helperLive(work) {
		return m.rejectLocked()
	}
	var e error
	m.plaintextFrames[0], e = secretformat.EncodeSigning(secretformat.IAMSigning, base64.StdEncoding.EncodeToString(m.signingRaw[:]))
	if e != nil || !helperLive(work) || m.generateEndpoint(work, at) != nil || !helperLive(work) {
		return m.rejectLocked()
	}
	return nil
}
func (m *provisionMaterial) rejectLocked() error {
	m.failed = true
	m.discardLocked()
	return errProvisionMaterial
}
func (m *provisionMaterial) discardLocked() {
	clear(m.wrapping[:])
	clear(m.signingRaw[:])
	for i := range m.plaintextFrames {
		clear(m.plaintextFrames[i])
		m.plaintextFrames[i] = nil
	}
	m.ring = nil
	m.bootstrapState = statecontrol.FreshState{}
}
func (m *provisionMaterial) close() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	m.discardLocked()
	m.ctx = nil
	clear(m.environment[:])
	clear(m.wrappingID[:])
	clear(m.signingRecordID[:])
	m.endpointIDs = [3][16]byte{}
	clear(m.requestID[:])
	m.auditEventIDs = [2][16]byte{}
	clear(m.account[:])
}
