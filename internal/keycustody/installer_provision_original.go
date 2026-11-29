// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"time"

	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/durableaudit"
	"github.com/gonz0w/aervium-core/internal/durableconfig"
	"github.com/gonz0w/aervium-core/internal/durableendpoint"
	"github.com/gonz0w/aervium-core/internal/operatorprotocol"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

type installerOriginalProvision struct {
	attempt                 *installerProvision
	prefix                  *installerDatabasePrefix
	database                *databaseProcess
	material                *provisionMaterial
	config                  durableconfig.Config
	checked, profileEntered bool
}

// This fixed source path remains unavailable before ALL native qualification.
// No caller can supply entropy, keys, clock, state, database or admission flags.
func provisionInstalled(ctx context.Context, path string) (string, error) {
	if !databaseworker.DurableActivationAvailable() || ctx == nil || ctx.Err() != nil {
		return "", errIdentityOwner
	}
	work, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	prefix, e := newInstallerDatabasePrefix(work, path)
	if e != nil {
		return "", e
	}
	owner := prefix.local.state
	db, ok := owner.database.(*databaseProcess)
	if !ok || owner.config == nil {
		if prefix.close() != nil {
			return "", errIdentityLifetimeShutdown
		}
		return "", errIdentityOwner
	}
	original := &installerOriginalProvision{prefix: prefix, database: db, config: *owner.config}
	p := &installerProvision{ops: original}
	original.attempt = p
	e = p.run()
	if !p.finished {
		if prefix.close() != nil {
			e = errIdentityLifetimeShutdown
		}
	}
	if e != nil {
		return "", e
	}
	if !privateLive(work) {
		return "", errProvisionRecovery
	}
	v, e := original.config.Values()
	if e != nil {
		return "", errProvisionRecovery
	}
	return v.Paths.ProfileDir + "/bootstrap-v1.json", nil
}

func (o *installerOriginalProvision) owner() *installerStorageState {
	if o == nil || o.prefix == nil || o.prefix.local == nil {
		return nil
	}
	return o.prefix.local.state
}
func (o *installerOriginalProvision) begin() (context.Context, error) {
	s := o.owner()
	if s == nil || s.lifetime == nil {
		return nil, errIdentityOwner
	}
	ctx, e := s.lifetime.begin()
	if e != nil {
		return nil, e
	}
	if s.guard() != nil {
		_ = s.lifetime.finish(errIdentityLifetimeShutdown)
		return nil, errIdentityLifetimeShutdown
	}
	return ctx, nil
}
func (o *installerOriginalProvision) guard() error {
	s := o.owner()
	// Each fixed T/F exchange independently verifies the actual DB session on
	// both sides. Here retain every original parent source/key/native binding;
	// don't spend duplicate SQL checks per metadata field and exhaust the fixed64.
	if s == nil || o.database == nil || !o.database.ready || o.database.closed || s.guardSources() != nil || o.database.sources == nil || o.database.sources.revalidate() != nil || s.publisher != nil && s.publisher.revalidate() != nil || s.guardSources() != nil {
		return errIdentityOwner
	}
	return nil
}
func (o *installerOriginalProvision) seed(ctx context.Context) (statecontrol.Binding, error) {
	v, e := o.config.Values()
	if e != nil || o.guard() != nil {
		return statecontrol.Binding{}, errIdentityOwner
	}
	var account [12]byte
	copy(account[:], v.AccountID)
	o.material, e = newProvisionMaterial(ctx, account)
	if e != nil || o.guard() != nil {
		return statecontrol.Binding{}, errIdentityOwner
	}
	return statecontrol.Binding{Environment: o.material.environment, Account: account}, nil
}
func (o *installerOriginalProvision) files(ctx context.Context) error {
	return prepareInstallerPublicationOwned(o.owner(), ctx)
}

// After the positive preflight/file preflight, the remaining fixed path requires
// at most54 checks: key2, registration2, Begin2, time2, bootstrap guard2,
// four*(reservation2+time2+Seal guards4), Prepare2, time2, Commit2,
// committed material guards4, profile2. No reset/increase/refund is introduced.
const provisionRemainingChecks = 54

type provisionCheckBudget interface{ remainingChecks() int }

func (o *installerOriginalProvision) budget() bool {
	p := o.database
	if p == nil || p.inspected == nil || *p.inspected != o.attempt.binding || p.freshFlow != nil {
		return false
	}
	b, ok := p.child.(provisionCheckBudget)
	return ok && b.remainingChecks() >= provisionRemainingChecks
}
func (o *installerOriginalProvision) wrapping(ctx context.Context) (statecontrol.KeyLifetime, error) {
	if o.guard() != nil || o.material == nil || o.material.generateWrapping(ctx) != nil || o.guard() != nil {
		return statecontrol.KeyLifetime{}, errIdentityOwner
	}
	return statecontrol.KeyLifetime{ID: o.material.wrappingID, Slot: 1}, nil
}
func (o *installerOriginalProvision) key() error { return o.owner().publisher.key(o.material.ring) }
func (o *installerOriginalProvision) bootstrap(ctx context.Context, at statecontrol.UTC) (statecontrol.FreshState, error) {
	if o.guard() != nil || o.material.bootstrap(ctx, at) != nil || o.owner().guard() != nil {
		return statecontrol.FreshState{}, errIdentityOwner
	}
	return o.material.bootstrapState, nil
}
func (o *installerOriginalProvision) transaction(ctx context.Context, q databaseworker.TransactionRequest) (databaseworker.TransactionResult, error) {
	r, _, e := o.database.transaction(ctx, q)
	return r, e
}
func (o *installerOriginalProvision) fresh(ctx context.Context, q databaseworker.FreshRequest) (databaseworker.FreshResult, statecontrol.HydratedState, error) {
	return o.database.fresh(ctx, q)
}
func (o *installerOriginalProvision) seal(ctx context.Context, t *installerSealTicket, index int) ([]byte, error) {
	return o.sealOriginal(ctx, t, index)
}
func (o *installerOriginalProvision) now() time.Time { return time.Now() }
func (o *installerOriginalProvision) audit(ctx context.Context, packet *statecontrol.FreshState, at statecontrol.UTC) error {
	work, cancel, e := privateAttempt(ctx)
	if e != nil {
		return e
	}
	defer cancel()
	if !privateLive(work) || o.guard() != nil || !privateLive(work) || packet == nil || o.material == nil {
		return errIdentityOwner
	}
	m := o.material
	b := durableaudit.Binding{Environment: packet.Binding.Environment, Account: string(packet.Binding.Account[:])}
	for i := range packet.Audit {
		phase, result := "attempt", "attempt"
		if i == 1 {
			phase, result = "result", "success"
		}
		record := durableaudit.Record{Binding: b, EventID: m.auditEventIDs[i], RequestID: m.requestID, Sequence: uint64(i + 1), Time: durableaudit.UTC{Seconds: at.Seconds, Nanoseconds: at.Nanoseconds}, Service: "operator", Action: "Provision", Result: result, Phase: phase}
		if !privateLive(work) {
			return errIdentityOwner
		}
		canonical, e := durableaudit.Encode(record)
		if e != nil || !privateLive(work) || len(canonical) < 1 || len(canonical) > durableaudit.MaxRecordBytes {
			return errIdentityOwner
		}
		recordBytes := len(canonical)
		if recordBytes < 1 || recordBytes > 2048 {
			return errIdentityOwner
		}
		packet.Audit[i] = durableaudit.EventRow{Binding: b, Sequence: record.Sequence, EventID: record.EventID, Contract: 1, Canonical: canonical, RecordBytes: uint32(recordBytes)}
	}
	if !privateLive(work) || o.guard() != nil || !privateLive(work) {
		return errIdentityOwner
	}
	return nil
}
func (o *installerOriginalProvision) checkCommitted(ctx context.Context, h statecontrol.HydratedState, packet statecontrol.FreshState, at statecontrol.UTC) error {
	work, cancel, e := privateAttempt(ctx)
	if e != nil {
		return e
	}
	defer cancel()
	if o.checked || !privateLive(work) || o.owner().guard() != nil || !privateLive(work) || !statecontrol.FreshReadbackMatches(h, packet) || o.material == nil || !o.attempt.committed || !privateLive(work) {
		return errProvisionRecovery
	}
	m := o.material
	actual, e := m.ring.OpenSigning(packet.Signing.Bytes, packet.Signing.Context)
	if e != nil || actual != base64.StdEncoding.EncodeToString(m.signingRaw[:]) || !privateLive(work) || durableendpoint.CheckActiveMaterial(durableendpoint.Binding{Environment: packet.Binding.Environment, Account: string(packet.Binding.Account[:])}, packet.EndpointSecrets, packet.Certificates[0].DER, packet.Certificates[1].DER, durableendpoint.UTC{Seconds: at.Seconds, Nanoseconds: at.Nanoseconds}, m.ring) != nil || !privateLive(work) || o.owner().guard() != nil || !privateLive(work) {
		return errProvisionRecovery
	}
	o.checked = true
	return nil
}
func (o *installerOriginalProvision) profile() error {
	if o.attempt == nil || !o.attempt.committed || !o.checked || o.profileEntered || o.material == nil {
		return errProvisionRecovery
	}
	work, cancel, e := privateAttempt(o.attempt.ctx)
	if e != nil {
		return e
	}
	defer cancel()
	if !privateLive(work) || o.guard() != nil || !privateLive(work) {
		return errProvisionRecovery
	}
	o.profileEntered = true
	m := o.material
	profile, e := operatorprotocol.NewProfile(&o.config, operatorprotocol.ProfileInput{EnvironmentID: hex.EncodeToString(m.environment[:]), PublicCADER: m.bootstrapState.Certificates[0].DER, AccessKeyID: m.bootstrapState.AccessKeyID, SecretAccessKey: base64.StdEncoding.EncodeToString(m.signingRaw[:])})
	if e != nil || !privateLive(work) {
		return errProvisionRecovery
	}
	// Serialization is positively complete under its own bound before the file
	// dependency begins. Publication owns its existing separate five-second bound
	// within the SAME original action; an expired/pending serialization cannot renew.
	cancel()
	return o.owner().publisher.profile(profile)
}

func (o *installerOriginalProvision) end(failure error) error {
	s := o.owner()
	if s == nil || s.lifetime == nil {
		return errIdentityLifetimeShutdown
	}
	if errors.Is(failure, errIdentityLifetimeShutdown) {
		_ = s.lifetime.finish(errIdentityLifetimeShutdown)
		return errIdentityLifetimeShutdown
	}
	// Abort only the still-active original outer stage. A definite prior abort
	// and a positive COMMIT are never replayed or reclassified for cleanup.
	flow := o.database.freshFlow
	if failure != nil && flow != nil && !flow.done && flow.phase != 0 {
		r, _, e := o.database.fresh(o.attempt.ctx, databaseworker.FreshRequest{Action: databaseworker.AbortFresh, Binding: o.attempt.binding})
		if e != nil || r.Code != databaseworker.FreshAborted || r.Commit != statecontrol.RolledBack {
			_ = s.lifetime.finish(errIdentityLifetimeShutdown)
			return errIdentityLifetimeShutdown
		}
	}
	if o.database.close() != nil {
		_ = s.lifetime.finish(errIdentityLifetimeShutdown)
		return errIdentityLifetimeShutdown
	}
	if s.lifetime.finish(nil) != nil || o.prefix.close() != nil {
		return errIdentityLifetimeShutdown
	}
	if o.material != nil {
		o.material.close()
		o.material = nil
	}
	return nil
}
