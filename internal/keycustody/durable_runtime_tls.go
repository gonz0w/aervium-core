// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"io"
	"sync"
	"time"
)

// TLS receives only this fixed owner-backed signer, never the startup private
// key. Public returns a detached copy; Sign acquires fresh original authority.
type durableTLSSigner struct {
	owner  *durableServiceOwner
	public []byte
	joins  *runtimeSignJoin
}

func (s *durableTLSSigner) Public() crypto.PublicKey {
	if s == nil || len(s.public) != 65 {
		return nil
	}
	p, e := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), bytes.Clone(s.public))
	if e != nil {
		return nil
	}
	return p
}
func (s *durableTLSSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) (signature []byte, result error) {
	if s == nil || s.owner == nil || len(digest) != 32 || opts == nil || opts.HashFunc() != crypto.SHA256 || s.joins == nil || !s.joins.begin() {
		return nil, errIdentityOwner
	}
	defer s.joins.end()
	if !s.owner.operation.TryLock() {
		return nil, errIdentityOwner
	}
	o := s.owner
	defer o.operation.Unlock()
	if o.private == nil || o.private.state == nil || o.ops == nil {
		return nil, errIdentityOwner
	}
	state := o.private.state
	db, ok := o.ops.database.(*databaseProcess)
	if !ok {
		return nil, errIdentityOwner
	}
	// The original service parent remains the cancellation authority. TLS has no
	// caller-selected key/context/clock; each Sign establishes one fixed epoch.
	o.ops.request = context.Background()
	defer func() { o.ops.request = nil }()
	e := state.run(true, func(work context.Context) error {
		held, committed := false, false
		defer func() {
			if held && !committed {
				_, _, _ = db.read(work, databaseworker.ReadRequest{Action: databaseworker.AbortRead, Binding: state.binding})
			}
		}()
		if _, _, e := db.read(work, databaseworker.ReadRequest{Action: databaseworker.BeginEndpoint, Binding: state.binding}); e != nil {
			return e
		}
		held = true
		at, e := state.confirmTime(work)
		if e != nil {
			return e
		}
		_, current, e := db.read(work, databaseworker.ReadRequest{Action: databaseworker.LoadEndpoint, Binding: state.binding, Time: at})
		if e != nil {
			return e
		}
		m, e := state.ops.checkMaterial(work, current, at)
		if e != nil || m == nil {
			return errIdentityLifetimeShutdown
		}
		defer m.discard()
		if m.leaf == nil || m.leaf.Curve != elliptic.P256() {
			return errIdentityLifetimeShutdown
		}
		currentPublic, e := m.leaf.PublicKey.Bytes()
		if e != nil || !bytes.Equal(currentPublic, s.public) || !bytes.Equal(current.Endpoint.Leaf, state.loaded.Endpoint.Leaf) || !privateLive(work) || state.ops.guard() != nil || !privateLive(work) {
			return errIdentityLifetimeShutdown
		}

		// Exactly one fixed P-256/SHA-256 signing operation, never executed by the
		// permitted metadata/fake tests. The TLS caller cannot supply entropy.
		signature, e = m.leaf.Sign(rand.Reader, digest, crypto.SHA256)
		if e != nil || !privateLive(work) || state.ops.guard() != nil || !privateLive(work) {
			return errIdentityLifetimeShutdown
		}
		finalTime, e := state.confirmTime(work)
		if e != nil || statusPublicCertificates(work, current, finalTime) != nil || !privateLive(work) || state.ops.guard() != nil || !privateLive(work) {
			return errIdentityLifetimeShutdown
		}
		if _, _, e = db.read(work, databaseworker.ReadRequest{Action: databaseworker.CompleteEndpoint, Binding: state.binding, Time: finalTime}); e != nil {
			return e
		}
		committed = true
		if !privateLive(work) || state.ops.guard() != nil || !privateLive(work) {
			return errIdentityLifetimeShutdown
		}
		return nil
	})
	if e != nil {
		clear(signature)
		return nil, e
	}
	return signature, nil
}
func (o *durableServiceOwner) runtimeTLSCertificate() (tls.Certificate, error) {
	if o == nil || !o.operation.TryLock() {
		return tls.Certificate{}, errIdentityOwner
	}
	defer o.operation.Unlock()
	if o.private == nil || o.private.state == nil {
		return tls.Certificate{}, errIdentityOwner
	}
	s := o.private.state
	s.operation.Lock()
	defer s.operation.Unlock()
	if !s.ready || s.closed || s.failed.Load() || s.material == nil || s.material.leaf == nil || len(s.loaded.Endpoint.Leaf) == 0 || len(s.loaded.Endpoint.CA) == 0 {
		return tls.Certificate{}, errIdentityOwner
	}
	if s.material.leaf.Curve != elliptic.P256() {
		return tls.Certificate{}, errIdentityOwner
	}
	pub, e := s.material.leaf.PublicKey.Bytes()
	if e != nil || len(pub) != 65 {
		return tls.Certificate{}, errIdentityOwner
	}
	signer := &durableTLSSigner{owner: o, joins: newRuntimeSignJoin(), public: bytes.Clone(pub)}
	return tls.Certificate{Certificate: [][]byte{bytes.Clone(s.loaded.Endpoint.Leaf), bytes.Clone(s.loaded.Endpoint.CA)}, PrivateKey: signer}, nil
}

// Preserve the one shutdown ceiling captured BEFORE request cancellation/drain;
// the existing owner's Stop transition may shorten it, never start a fresh five.
func (o *durableServiceOwner) closeRuntimeBound(deadline time.Time) error {
	if o == nil || deadline.IsZero() || !time.Now().Before(deadline) || deadline.After(time.Now().Add(5*time.Second)) || !o.operation.TryLock() {
		return errIdentityLifetimeShutdown
	}
	defer o.operation.Unlock()
	if o.private == nil || o.ops == nil {
		return errIdentityLifetimeShutdown
	}
	if o.ops.ceiling.IsZero() || deadline.Before(o.ops.ceiling) {
		o.ops.ceiling = deadline
	}
	return o.private.close()
}

// This private join counter tracks real Sign entries, not permission to sign.
// Closing stops admission; positive zero/join is needed before key/owner release.
type runtimeSignJoin struct {
	mu      sync.Mutex
	active  uint64
	closed  bool
	enabled bool
	done    chan struct{}
}

func newRuntimeSignJoin() *runtimeSignJoin { return &runtimeSignJoin{done: make(chan struct{})} }
func (j *runtimeSignJoin) activate() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed || j.enabled {
		return false
	}
	j.enabled = true
	return true
}
func (j *runtimeSignJoin) begin() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.enabled || j.closed || j.active == ^uint64(0) {
		return false
	}
	j.active++
	return true
}
func (j *runtimeSignJoin) end() {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.active == 0 {
		panic("unbalanced private TLS join")
	}
	j.active--
	if j.closed && j.active == 0 {
		close(j.done)
	}
}
func (j *runtimeSignJoin) stop() <-chan struct{} {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.closed {
		j.closed = true
		if j.active == 0 {
			close(j.done)
		}
	}
	return j.done
}
