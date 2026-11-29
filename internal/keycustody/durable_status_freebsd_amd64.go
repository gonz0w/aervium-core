// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"sync"
	"syscall"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
	"github.com/gonz0w/aervium-core/internal/localidentity"
	"github.com/gonz0w/aervium-core/internal/operatorprotocol"
	"github.com/gonz0w/aervium-core/internal/secretformat"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

// Availability only: no selected-key extraction, envelope opening or private
// material verification. Every live ciphertext's wrapping ID must be available;
// retired history with no current ciphertext need not fit the bounded live ring.
func statusHeldKeys(ctx context.Context, s *identityOwnerState, state statecontrol.HydratedState) error {
	if s == nil || s.role != identityWriter || !privateLive(ctx) {
		return errIdentityOwner
	}
	h, ok := s.controls.(*nativeHeldControlSources)
	if !ok || h.openPrivateKey(ctx, s.initial) != nil {
		return errIdentityOwner
	}
	h.operation.Lock()
	defer h.operation.Unlock()
	if !h.privateLowerGuard(ctx, s.initial, true) || state.Control.Binding.Environment == ([16]byte{}) || string(state.Control.Binding.Account[:]) != h.values.AccountID {
		return errIdentityOwner
	}
	b, ok := h.controlBytes(h.key)
	if !ok {
		return errIdentityOwner
	}
	defer clear(b)
	ring, e := secretformat.ParseKeyRing(b)
	if e != nil || !privateLive(ctx) {
		return errIdentityOwner
	}
	canonical, e := ring.Encode()
	if e != nil || !bytes.Equal(b, canonical) || !privateLive(ctx) {
		clear(canonical)
		return errIdentityOwner
	}
	defer clear(canonical)
	var document struct{ Keys []struct{ ID string } }
	if json.Unmarshal(canonical, &document) != nil || len(document.Keys) < 1 || len(document.Keys) > 16 {
		return errIdentityOwner
	}
	present := make(map[[16]byte]bool, len(document.Keys))
	for _, row := range document.Keys {
		var id [16]byte
		decoded, e := hex.DecodeString(row.ID)
		if e != nil || len(decoded) != 16 {
			return errIdentityOwner
		}
		copy(id[:], decoded)
		if id == ([16]byte{}) || present[id] {
			return errIdentityOwner
		}
		present[id] = true
	}
	if !present[state.Control.ActiveKey.ID] {
		return errIdentityOwner
	}
	for _, r := range state.Credentials {
		if !privateLive(ctx) || r.Secret.Context.Environment != secretformat.ID(state.Control.Binding.Environment) || r.Secret.Context.Account != h.values.AccountID || !present[[16]byte(r.Secret.Context.WrappingKey)] {
			return errIdentityOwner
		}
	}
	for _, r := range state.Endpoint.Secrets {
		if !privateLive(ctx) || r.Binding.Environment != state.Control.Binding.Environment || r.Binding.Account != h.values.AccountID || !present[r.WrappingKeyID] {
			return errIdentityOwner
		}
	}
	if !h.privateLowerGuard(ctx, s.initial, true) {
		return errIdentityOwner
	}
	return nil
}

type nativeStatusProfile struct {
	mu                               sync.Mutex
	owner                            *identityOwnerState
	storage                          *nativeHeldStorageSources
	controls                         *nativeHeldControlSources
	parent                           opened
	hasParent                        bool
	leaf                             opened
	file                             *os.File
	closeFileTried, closeParentTried bool
	attempted, closed                bool
	closeErr                         error
	ready                            bool
	digest                           [32]byte
}

func newStatusProfile(s *identityOwnerState) statusProfileSources {
	p := &nativeStatusProfile{owner: s}
	if s != nil {
		p.storage, _ = s.storage.(*nativeHeldStorageSources)
		p.controls, _ = s.controls.(*nativeHeldControlSources)
	}
	return p
}
func (p *nativeStatusProfile) guard(ctx context.Context) bool {
	s := p.owner
	if p.closed || s == nil || s.role != identityWriter || s.lifetime == nil || s.lifetime.state == nil || ctx != s.lifetime.state.ctx || !privateLive(ctx) || p.storage == nil || p.controls == nil {
		return false
	}
	current, e := localidentity.CaptureCredentials()
	if e != nil || !samePrivateCredentials(s.initial, current) || !privateLive(ctx) || p.controls.revalidate() != nil || !privateLive(ctx) || p.storage.revalidate() != nil || !privateLive(ctx) || s.sources == nil || s.sources.Revalidate() != nil || !privateLive(ctx) {
		return false
	}
	current, e = localidentity.CaptureCredentials()
	return e == nil && samePrivateCredentials(s.initial, current) && privateLive(ctx)
}
func (p *nativeStatusProfile) config(ctx context.Context) (*durableconfig.Config, error) {
	h := p.controls
	h.operation.Lock()
	defer h.operation.Unlock()
	if !h.privateLowerGuard(ctx, p.owner.initial, true) {
		return nil, errIdentityOwner
	}
	b, ok := h.controlBytes(h.config)
	if !ok {
		return nil, errIdentityOwner
	}
	c, e := durableconfig.Parse(b)
	if e != nil || !h.privateLowerGuard(ctx, p.owner.initial, true) {
		return nil, errIdentityOwner
	}
	return c, nil
}
func (p *nativeStatusProfile) parentGuard(ctx context.Context) bool {
	if !p.guard(ctx) || !p.hasParent || !storageFDFlags(p.parent.fd, false) {
		return false
	}
	p.storage.operation.Lock()
	defer p.storage.operation.Unlock()
	nodes := p.storage.anchors[7].nodes
	if len(nodes) < 2 || !privateLive(ctx) {
		return false
	}
	observed := opened{fd: p.parent.fd}
	if !inspect(&observed, p.owner.initial.RealUID, false, true) {
		return false
	}
	before := nodes[len(nodes)-1]
	return sameStorageDirectory(observed.stat, before.stat) && sameFS(observed.fs, before.fs) && sameACL(observed.acl, before.acl) && privateLive(ctx)
}
func (p *nativeStatusProfile) leafGuard(ctx context.Context) bool {
	if p.file == nil || !p.parentGuard(ctx) || !storageFDFlags(p.leaf.fd, false) {
		return false
	}
	after := opened{fd: p.leaf.fd}
	if !inspect(&after, p.owner.initial.RealUID, true, true) || after.stat.Gid != p.owner.initial.RealGID || !sameControlStat(after.stat, p.leaf.stat) || !sameFS(after.fs, p.leaf.fs) || !sameACL(after.acl, p.leaf.acl) {
		return false
	}
	var edge syscall.Stat_t
	return syscall.Fstatat(p.parent.fd, "bootstrap-v1.json", &edge, noFollowStat) == nil && sameControlStat(edge, p.leaf.stat) && privateLive(ctx)
}
func (p *nativeStatusProfile) read(ctx context.Context) ([]byte, error) {
	if !p.leafGuard(ctx) {
		return nil, errIdentityOwner
	}
	b := make([]byte, operatorprotocol.MaxProfileBytes+1)
	if !privateLive(ctx) {
		clear(b)
		return nil, errIdentityOwner
	}
	n, e := p.file.ReadAt(b, 0)
	if e != io.EOF || n < 1 || n > operatorprotocol.MaxProfileBytes || int64(n) != p.leaf.stat.Size || !p.leafGuard(ctx) {
		clear(b)
		return nil, errIdentityOwner
	}
	return b[:n], nil
}
func (p *nativeStatusProfile) check(ctx context.Context, state statecontrol.HydratedState) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.attempted || !p.guard(ctx) {
		return errIdentityOwner
	}
	p.attempted = true
	config, e := p.config(ctx)
	if e != nil {
		return errIdentityOwner
	}
	values, e := config.Values()
	if e != nil || string(state.Control.Binding.Account[:]) != values.AccountID {
		return errIdentityOwner
	}
	p.storage.operation.Lock()
	nodes := p.storage.anchors[7].nodes
	if len(nodes) < 2 {
		p.storage.operation.Unlock()
		return errIdentityOwner
	}
	parts, ok := components(values.Paths.ProfileDir)
	if !ok || len(parts) != len(nodes)-1 {
		p.storage.operation.Unlock()
		return errIdentityOwner
	}
	for j, name := range parts {
		if nodes[j+1].name != name {
			p.storage.operation.Unlock()
			return errIdentityOwner
		}
	}
	original := nodes[len(nodes)-1]
	if !privateLive(ctx) {
		p.storage.operation.Unlock()
		return errIdentityOwner
	}
	fd, e := installerPublishOpenAt(original.fd, ".", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	p.storage.operation.Unlock()
	if e != nil {
		return errIdentityOwner
	}
	p.parent = opened{fd: fd}
	p.hasParent = true
	if !p.parentGuard(ctx) {
		return errIdentityOwner
	}
	var edge syscall.Stat_t
	if !privateLive(ctx) || syscall.Fstatat(fd, "bootstrap-v1.json", &edge, noFollowStat) != nil || !p.parentGuard(ctx) {
		return errIdentityOwner
	}
	if !privateLive(ctx) {
		return errIdentityOwner
	}
	fd, e = openAt(fd, "bootstrap-v1.json", false)
	if e != nil {
		return errIdentityOwner
	}
	p.leaf = opened{fd: fd}
	p.file = os.NewFile(uintptr(fd), "bootstrap-profile")
	if p.file == nil {
		p.closeErr = errIdentityLifetimeShutdown
		retainIdentityShutdown(p)
		return p.closeErr
	}
	if !privateLive(ctx) || !inspect(&p.leaf, p.owner.initial.RealUID, true, true) || p.leaf.stat.Gid != p.owner.initial.RealGID || !sameControlStat(edge, p.leaf.stat) || !p.leafGuard(ctx) {
		return errIdentityOwner
	}
	b, e := p.read(ctx)
	if e != nil {
		return e
	}
	defer clear(b)
	profile, e := operatorprotocol.ParseProfile(b)
	if e != nil || !privateLive(ctx) || profile.CheckPublicBinding(config, state.Control.Binding.Environment, state.Endpoint.CA) != nil || !privateLive(ctx) {
		return errIdentityOwner
	}
	after, e := p.read(ctx)
	if e != nil {
		return e
	}
	defer clear(after)
	if !bytes.Equal(b, after) || !p.guard(ctx) {
		return errIdentityOwner
	}
	p.digest = sha256.Sum256(b)
	p.ready = true
	return nil
}
func (p *nativeStatusProfile) revalidate(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.ready || !p.guard(ctx) {
		return errIdentityOwner
	}
	b, e := p.read(ctx)
	if e != nil {
		return e
	}
	defer clear(b)
	if sha256.Sum256(b) != p.digest || !p.guard(ctx) {
		return errIdentityOwner
	}
	return nil
}
func (p *nativeStatusProfile) close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return p.closeErr
	}
	p.closed = true
	p.ready = false
	if p.closeErr != nil {
		retainIdentityShutdown(p)
		return p.closeErr
	}
	if p.file != nil && !p.closeFileTried {
		p.closeFileTried = true
		if p.file.Close() != nil {
			p.closeErr = errIdentityLifetimeShutdown
			retainIdentityShutdown(p)
			return p.closeErr
		}
		p.file = nil
	}
	if p.hasParent && !p.closeParentTried {
		p.closeParentTried = true
		if syscall.Close(p.parent.fd) != nil {
			p.closeErr = errIdentityLifetimeShutdown
			retainIdentityShutdown(p)
			return p.closeErr
		}
		p.hasParent = false
	}
	p.owner = nil
	p.storage = nil
	p.controls = nil
	return nil
}
