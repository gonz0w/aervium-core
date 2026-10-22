// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"time"

	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

// One finite read-only compatibility observation. These private operations are
// fixed below; no product caller supplies ownership, a clock or success flags.
type durableStatusOperations interface {
	begin() (context.Context, error)
	guard() error
	account(context.Context) ([12]byte, error)
	transaction(context.Context, databaseworker.TransactionRequest) (databaseworker.TransactionResult, statecontrol.HydratedState, error)
	keys(context.Context, statecontrol.HydratedState) error
	public(context.Context, statecontrol.HydratedState, statecontrol.UTC) error
	profile(context.Context, statecontrol.HydratedState) error
	now() time.Time
	end(error) error
}
type durableStatus struct {
	ops      durableStatusOperations
	ctx      context.Context
	action   context.Context
	finished bool
}

func (*durableStatus) String() string     { return "[durable status redacted]" }
func (s *durableStatus) GoString() string { return s.String() }

func statusInstalled(ctx context.Context, path string) error {
	if !databaseworker.DurableActivationAvailable() || ctx == nil || ctx.Err() != nil {
		return errIdentityOwner
	}
	work, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	original := &statusOriginal{ctx: work, path: path}
	return (&durableStatus{ops: original, action: work}).run()
}
func (s *durableStatus) guard() error {
	if s == nil || s.ops == nil || s.finished || !privateLive(s.ctx) || s.ops.guard() != nil || !privateLive(s.ctx) {
		return errIdentityOwner
	}
	return nil
}
func (s *durableStatus) run() (result error) {
	if s == nil || s.ops == nil || s.ctx != nil || s.finished || !privateLive(s.action) {
		return errIdentityOwner
	}
	ctx, e := s.ops.begin()
	if e != nil {
		return e
	}
	s.ctx = ctx
	defer func() {
		if recover() != nil {
			result = errIdentityLifetimeShutdown
		}
		cleanup := func() (out error) {
			defer func() {
				if recover() != nil {
					out = errIdentityLifetimeShutdown
				}
			}()
			return s.ops.end(result)
		}()
		s.finished = true
		if cleanup != nil || errors.Is(result, errIdentityLifetimeShutdown) {
			result = errIdentityLifetimeShutdown
			retainIdentityShutdown(s)
		} else if result == nil && !privateLive(s.action) {
			// Positive cleanup does not extend the whole observation budget.
			// The owner wrapper is intentionally cancelled by positive close;
			// the original finite action remains independently observable.
			result = errIdentityOwner
		}
	}()
	if s.guard() != nil {
		return errIdentityOwner
	}
	account, e := s.ops.account(ctx)
	if e != nil || s.guard() != nil {
		return errIdentityOwner
	}
	resultBinding, _, e := s.ops.transaction(ctx, databaseworker.TransactionRequest{Action: databaseworker.DiscoverState, Binding: statecontrol.Binding{Account: account}})
	if e != nil {
		return e
	}
	if !durableConfirmed(resultBinding, databaseworker.DiscoverState) || resultBinding.Binding.Environment == ([16]byte{}) || resultBinding.Binding.Account != account || s.guard() != nil {
		return errIdentityLifetimeShutdown
	}
	resultState, state, e := s.ops.transaction(ctx, databaseworker.TransactionRequest{Action: databaseworker.LoadState, Binding: resultBinding.Binding})
	if e != nil {
		return e
	}
	if !durableConfirmed(resultState, databaseworker.LoadState) || state.Control.Binding != resultBinding.Binding || state.Control.ActiveKey.ID == ([16]byte{}) || s.guard() != nil {
		return errIdentityLifetimeShutdown
	}
	if s.ops.keys(ctx, state) != nil || s.guard() != nil {
		return errIdentityOwner
	}
	at, e := statusWall(state.Control.Watermark, s.ops.now())
	if e != nil {
		return e
	}
	if s.guard() != nil || s.ops.public(ctx, state, at) != nil || s.guard() != nil || s.ops.profile(ctx, state) != nil || s.guard() != nil {
		return errIdentityOwner
	}
	return nil
}
func statusWall(stored statecontrol.UTC, now time.Time) (statecontrol.UTC, error) {
	wall := now.Round(0).UTC()
	nano := wall.Nanosecond()
	if nano < 0 || nano > 999999999 {
		return statecontrol.UTC{}, errIdentityOwner
	}
	at := statecontrol.UTC{Seconds: wall.Unix(), Nanoseconds: int32(nano)}
	if !privateUTC(stored) || !privateUTC(at) || privateBefore(at, stored) {
		return statecontrol.UTC{}, errIdentityOwner
	}
	return at, nil
}

// Public compatibility only, after this SAME owner's complete strict LoadState.
// No key is opened, decrypted, used for signing or returned by this check.
func statusPublicCertificates(ctx context.Context, state statecontrol.HydratedState, at statecontrol.UTC) error {
	if !privateLive(ctx) || !privateUTC(at) || len(state.Endpoint.CA) < 1 || len(state.Endpoint.CA) > 8192 || len(state.Endpoint.Leaf) < 1 || len(state.Endpoint.Leaf) > 8192 {
		return errIdentityOwner
	}
	ca, e := x509.ParseCertificate(state.Endpoint.CA)
	if e != nil || !bytes.Equal(ca.Raw, state.Endpoint.CA) || !privateLive(ctx) {
		return errIdentityOwner
	}
	if ca.CheckSignatureFrom(ca) != nil || !privateLive(ctx) {
		return errIdentityOwner
	}
	leaf, e := x509.ParseCertificate(state.Endpoint.Leaf)
	if e != nil || !bytes.Equal(leaf.Raw, state.Endpoint.Leaf) || !privateLive(ctx) {
		return errIdentityOwner
	}
	for _, c := range []*x509.Certificate{ca, leaf} {
		if at.Seconds < c.NotBefore.Unix() || at.Seconds >= c.NotAfter.Unix() {
			return errIdentityOwner
		}
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	for _, name := range []string{"localhost", "127.0.0.1", "::1"} {
		if !privateLive(ctx) {
			return errIdentityOwner
		}
		chains, e := leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: time.Unix(at.Seconds, int64(at.Nanoseconds)).UTC(), DNSName: name, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
		if e != nil || len(chains) != 1 || len(chains[0]) != 2 || !bytes.Equal(chains[0][1].Raw, ca.Raw) || !privateLive(ctx) {
			return errIdentityOwner
		}
	}
	return nil
}

type statusProfileSources interface {
	check(context.Context, statecontrol.HydratedState) error
	revalidate(context.Context) error
	close() error
}
type statusOriginal struct {
	ctx            context.Context
	path           string
	prefix         *databasePrefix
	profileSources statusProfileSources
	db             *databaseProcess
}

func (o *statusOriginal) begin() (context.Context, error) {
	var e error
	o.prefix, e = newWriterDatabasePrefix(o.ctx, o.path)
	if e != nil {
		return nil, e
	}
	s := o.prefix.owner.state
	o.db, _ = s.database.(*databaseProcess)
	if o.db == nil {
		if o.prefix.close() != nil {
			return nil, errIdentityLifetimeShutdown
		}
		return nil, errIdentityOwner
	}
	work, e := s.lifetime.begin()
	if e != nil {
		if o.prefix.close() != nil {
			return nil, errIdentityLifetimeShutdown
		}
		return nil, e
	}
	return work, nil
}
func (o *statusOriginal) owner() *identityOwnerState {
	if o == nil || o.prefix == nil || o.prefix.owner == nil {
		return nil
	}
	return o.prefix.owner.state
}
func (o *statusOriginal) guard() error {
	s := o.owner()
	if s == nil || s.guard() != nil || (o.profileSources != nil && o.profileSources.revalidate(s.lifetime.state.ctx) != nil) {
		return errIdentityOwner
	}
	return nil
}
func (o *statusOriginal) account(ctx context.Context) ([12]byte, error) {
	return privateControlAccount(ctx, o.owner().controls)
}
func (o *statusOriginal) transaction(ctx context.Context, q databaseworker.TransactionRequest) (databaseworker.TransactionResult, statecontrol.HydratedState, error) {
	return o.db.transaction(ctx, q)
}
func (o *statusOriginal) keys(ctx context.Context, state statecontrol.HydratedState) error {
	return statusHeldKeys(ctx, o.owner(), state)
}
func (*statusOriginal) public(ctx context.Context, state statecontrol.HydratedState, at statecontrol.UTC) error {
	return statusPublicCertificates(ctx, state, at)
}
func (o *statusOriginal) profile(ctx context.Context, state statecontrol.HydratedState) error {
	if o.profileSources != nil {
		return errIdentityOwner
	}
	o.profileSources = newStatusProfile(o.owner())
	if o.profileSources == nil {
		return errIdentityOwner
	}
	return o.profileSources.check(ctx, state)
}
func (*statusOriginal) now() time.Time { return time.Now() }
func (o *statusOriginal) end(failure error) error {
	s := o.owner()
	if s == nil || s.lifetime == nil {
		return errIdentityLifetimeShutdown
	}
	if errors.Is(failure, errIdentityLifetimeShutdown) || !privateLive(o.ctx) {
		_ = s.lifetime.finish(errIdentityLifetimeShutdown)
		return errIdentityLifetimeShutdown
	}
	if o.db == nil || o.db.close() != nil {
		_ = s.lifetime.finish(errIdentityLifetimeShutdown)
		return errIdentityLifetimeShutdown
	}
	if failure == nil && o.profileSources != nil && o.profileSources.revalidate(s.lifetime.state.ctx) != nil {
		_ = s.lifetime.finish(errIdentityLifetimeShutdown)
		retainIdentityShutdown(o)
		return errIdentityLifetimeShutdown
	}
	if o.profileSources != nil && o.profileSources.close() != nil {
		_ = s.lifetime.finish(errIdentityLifetimeShutdown)
		retainIdentityShutdown(o)
		return errIdentityLifetimeShutdown
	}
	if s.lifetime.finish(nil) != nil || o.prefix.close() != nil {
		return errIdentityLifetimeShutdown
	}
	o.profileSources = nil
	return nil
}
