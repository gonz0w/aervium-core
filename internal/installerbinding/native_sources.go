// SPDX-License-Identifier: BSD-3-Clause
package installerbinding

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
	"github.com/gonz0w/aervium-core/internal/localidentity"
)

var ErrNativeCleanup = errors.New("installer native source cleanup unconfirmed")

// NativeSources retains only the current installation's fixed read-only native
// sources. It grants no SQL, loaded-policy, catalog, key, process-control or
// historical cluster-continuity authority. Copies share one terminal lifetime.
type NativeSources struct{ state *nativeSourceState }

type nativeSourceObservation struct {
	data, global, control, pid, hba, ident, socketDirectory, socket Node
	sizes                                                           [4]int64
}
type nativeHeldSources interface {
	observe(context.Context) (nativeSourceObservation, error)
	readAt(context.Context, int, []byte, int64) (int, error)
	close() error
}
type nativeSourceOps struct {
	root    func() (localidentity.Credentials, error)
	open    func(context.Context, context.Context, *Plan, localidentity.Credentials) (nativeHeldSources, error)
	process func(context.Context, uint32, uint32, uint32) (nativeProcessIdentity, error)
}
type nativeSourceState struct {
	mu, operation sync.Mutex
	cleanup       sync.Once
	plan          *Plan
	ops           nativeSourceOps
	ctx           context.Context
	deadline      time.Time
	initial       localidentity.Credentials
	held          nativeHeldSources
	observation   nativeSourceObservation
	expected      Provenance
	process       nativeProcessIdentity
	pidHash       [32]byte
	attempted     bool
	ready         bool
	terminal      bool
	closeErr      error
}

var nativeSourceRoots = struct {
	sync.Mutex
	held      map[*nativeSourceState]struct{}
	uncertain bool
}{held: make(map[*nativeSourceState]struct{})}

func (NativeSources) String() string     { return "[installer native sources redacted]" }
func (s NativeSources) GoString() string { return s.String() }

// NewNativeSources opens nothing. It owns a detached selection before any
// native callback. Unsupported hosts receive an effect-free refusing instance.
func NewNativeSources(config *durableconfig.Config) *NativeSources {
	p, _ := New(config, nil)
	return newNativeSources(p, fixedNativeSourceOps())
}

func newNativeSources(p *Plan, ops nativeSourceOps) *NativeSources {
	var owned *Plan
	if p != nil {
		copy := *p
		owned = &copy
	}
	return &NativeSources{state: &nativeSourceState{plan: owned, ops: ops}}
}

// Open attempts once under the original finite action. Partial resources stay
// retained until Close, including on refusal. The parent must join this call
// and its database work before releasing this component. Cancellation does not
// claim to interrupt a blocking filesystem syscall.
func (h *NativeSources) Open(ctx context.Context) error {
	if h == nil || h.state == nil {
		return ErrBinding
	}
	s := h.state
	if !s.operation.TryLock() {
		return ErrBinding
	}
	defer s.operation.Unlock()
	s.mu.Lock()
	if s.attempted || s.terminal {
		s.mu.Unlock()
		return ErrBinding
	}
	s.attempted, s.ctx = true, ctx
	s.mu.Unlock()
	deadline, validDeadline := time.Time{}, false
	if ctx != nil {
		deadline, validDeadline = ctx.Deadline()
	}
	if ctx == nil || ctx.Err() != nil || !validDeadline || time.Until(deadline) <= 0 || time.Until(deadline) > 60*time.Second || s.plan == nil || !s.plan.valid ||
		s.ops.root == nil || s.ops.open == nil || s.ops.process == nil {
		return s.refuse()
	}
	s.deadline = deadline // Own the original deadline; never ask for a renewal.
	nativeSourceRoots.Lock()
	if nativeSourceRoots.uncertain {
		nativeSourceRoots.Unlock()
		_ = s.refuse()
		return ErrNativeCleanup
	}
	nativeSourceRoots.held[s] = struct{}{} // Before the first native operation.
	nativeSourceRoots.Unlock()
	attempt, cancel, err := s.attempt()
	if err != nil {
		return s.refuse()
	}
	defer cancel()
	initial, err := s.ops.root()
	if err != nil || !root(initial, initial) || !s.attemptLive(attempt) {
		return s.refuse()
	}
	initial.Groups = slices.Clone(initial.Groups)
	s.initial = initial
	// Even an opener returning a partial holder plus error remains owned.
	s.held, err = s.ops.open(ctx, attempt, s.plan, initial)
	if err != nil || s.held == nil || s.checkLocked(true, attempt) != nil {
		return s.refuse()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	attemptDeadline, _ := attempt.Deadline()
	if s.terminal || ctx.Err() != nil || attempt.Err() != nil || !time.Now().Before(attemptDeadline) || !time.Now().Before(s.deadline) {
		s.terminal = true
		return ErrBinding
	}
	s.ready = true
	return nil
}

func (s *nativeSourceState) live() bool {
	s.mu.Lock()
	live := !s.terminal && s.ctx != nil && s.ctx.Err() == nil && time.Now().Before(s.deadline)
	s.mu.Unlock()
	nativeSourceRoots.Lock()
	defer nativeSourceRoots.Unlock()
	return live && !nativeSourceRoots.uncertain
}
func (s *nativeSourceState) refuse() error {
	s.mu.Lock()
	s.terminal = true
	s.mu.Unlock()
	return ErrBinding
}
func (s *nativeSourceState) attempt() (context.Context, context.CancelFunc, error) {
	if !s.live() {
		return nil, nil, ErrBinding
	}
	deadline := minNativeDeadline(s.deadline, time.Now().Add(5*time.Second))
	ctx, cancel := context.WithDeadline(s.ctx, deadline)
	if !s.attemptLive(ctx) {
		cancel()
		return nil, nil, ErrBinding
	}
	return ctx, cancel, nil
}

func minNativeDeadline(original, attempt time.Time) time.Time {
	if original.Before(attempt) {
		return original
	}
	return attempt
}

func (s *nativeSourceState) attemptLive(ctx context.Context) bool {
	return nativeContextLive(ctx) && s.live()
}

// Check the wall deadline as well as timer-delivered cancellation. A delayed
// timer notification must not admit another syscall or a late ready result.
func nativeContextLive(ctx context.Context) bool {
	if ctx == nil || ctx.Err() != nil {
		return false
	}
	deadline, ok := ctx.Deadline()
	return ok && time.Now().Before(deadline)
}

func (s *nativeSourceState) credentials(attempt context.Context) bool {
	if !s.attemptLive(attempt) {
		return false
	}
	c, err := s.ops.root()
	return err == nil && root(s.initial, c) && s.attemptLive(attempt)
}

func (h *NativeSources) Check() error {
	_, err := h.Snapshot()
	return err
}

// Snapshot revalidates original sources before returning detached metadata.
// It neither transfers ownership nor excuses a subsequent retained guard.
func (h *NativeSources) Snapshot() (Provenance, error) {
	if h == nil || h.state == nil {
		return Provenance{}, ErrBinding
	}
	s := h.state
	if !s.operation.TryLock() {
		return Provenance{}, ErrBinding
	}
	defer s.operation.Unlock()
	if !s.ready || !s.live() {
		return Provenance{}, s.refuse()
	}
	attempt, cancel, err := s.attempt()
	if err != nil {
		return Provenance{}, s.refuse()
	}
	defer cancel()
	if s.checkLocked(false, attempt) != nil || !s.attemptLive(attempt) {
		return Provenance{}, s.refuse()
	}
	return s.expected, nil
}

func (s *nativeSourceState) read(attempt context.Context, which int, size int64) ([]byte, error) {
	limit := MaxAuthenticationBytes
	if which == 0 {
		limit = pgControlBytes
	} else if which == 1 {
		limit = maxPostmasterPIDBytes
	}
	if size < 1 || size > int64(limit) {
		return nil, ErrBinding
	}
	b := make([]byte, int(size)+1)
	used := 0
	for used < len(b) {
		if !s.credentials(attempt) {
			return nil, ErrBinding
		}
		n, err := s.held.readAt(attempt, which, b[used:], int64(used))
		if n < 0 || n > len(b)-used || n == 0 && err == nil || err != nil && err != io.EOF || !s.attemptLive(attempt) {
			return nil, ErrBinding
		}
		used += n
		if int64(used) > size {
			return nil, ErrBinding
		}
		if err == io.EOF {
			if int64(used) != size {
				return nil, ErrBinding
			}
			return b[:used], nil
		}
	}
	return nil, ErrBinding
}

func (s *nativeSourceState) checkLocked(first bool, attempt context.Context) error {
	if !s.credentials(attempt) || s.held == nil {
		return ErrBinding
	}
	before, err := s.held.observe(attempt)
	if err != nil || !nativeObservationValid(s.plan, before) || !first && before != s.observation {
		return ErrBinding
	}
	var data [4][]byte
	for i := range data {
		data[i], err = s.read(attempt, i, before.sizes[i])
		if err != nil {
			return ErrBinding
		}
	}
	control, err := parseClusterControl(data[0])
	if err != nil {
		return ErrBinding
	}
	pid, err := s.plan.parsePostmasterPID(data[1])
	if err != nil || !s.credentials(attempt) {
		return ErrBinding
	}
	process, err := s.ops.process(attempt, pid.pid, before.data.UID, before.data.GID)
	if err != nil || process.process.PID != pid.pid || process.process.UID != before.data.UID || process.process.GID != before.data.GID || process.process.Start == 0 || !s.credentials(attempt) {
		return ErrBinding
	}
	r, _ := s.plan.Route()
	expected := Provenance{DataDirectory: before.data, SocketDirectory: before.socketDirectory, Socket: before.socket,
		Postmaster: process.process, SystemIdentifier: control.systemIdentifier,
		HBA: Source{Node: before.hba, SHA256: sha256.Sum256(data[2]), Record: r.HBARule}, Ident: Source{Node: before.ident, SHA256: sha256.Sum256(data[3]), Record: r.IdentRule}}
	var ok bool
	expected.HBA.Line, ok = authenticationSource(data[2], r.HBARule, r.Database, true)
	if !ok {
		return ErrBinding
	}
	expected.Ident.Line, ok = authenticationSource(data[3], r.IdentRule, r.Database, false)
	pidHash := sha256.Sum256(data[1])
	if !ok || s.plan.CheckAuthenticationSources(expected, data[2], data[3]) != nil || !first &&
		(expected != s.expected || pidHash != s.pidHash || process != s.process) {
		return ErrBinding
	}
	// All chains and the original process are checked again AFTER all reads.
	after, err := s.held.observe(attempt)
	if err != nil || after != before || !s.credentials(attempt) {
		return ErrBinding
	}
	endProcess, err := s.ops.process(attempt, pid.pid, before.data.UID, before.data.GID)
	if err != nil || endProcess != process || !s.credentials(attempt) {
		return ErrBinding
	}
	if first {
		s.observation, s.expected, s.pidHash, s.process = before, expected, pidHash, process
	}
	return nil
}

func nativeObservationValid(p *Plan, v nativeSourceObservation) bool {
	uid, gid := p.values.Owners.PostgresUID, v.data.GID
	if !node(v.data, Directory, uid, gid, 0700) || gid == p.values.Owners.SocketGID || !node(v.global, Directory, uid, gid, 0700) ||
		!node(v.socketDirectory, Directory, uid, p.values.Owners.SocketGID, 0750) || !node(v.socket, Socket, uid, p.values.Owners.SocketGID, 0770) || v.socket.Links != 1 {
		return false
	}
	for _, n := range [...]Node{v.control, v.pid, v.hba, v.ident} {
		if !node(n, Regular, uid, gid, 0600) || n.Links != 1 {
			return false
		}
	}
	nodes := [...]Node{v.data, v.global, v.control, v.pid, v.hba, v.ident, v.socketDirectory, v.socket}
	for i, a := range nodes {
		for _, b := range nodes[:i] {
			if a.Device == b.Device && a.Inode == b.Inode {
				return false
			}
		}
	}
	return v.sizes[0] == pgControlBytes && v.sizes[1] > 0 && v.sizes[1] <= maxPostmasterPIDBytes &&
		v.sizes[2] > 0 && v.sizes[2] <= MaxAuthenticationBytes && v.sizes[3] > 0 && v.sizes[3] <= MaxAuthenticationBytes
}

// Close invalidates before joining any original native operation. It makes one
// close call per original handle, never retries an uncertain close, and retains
// a strong process root plus sticky refusal when release cannot be confirmed.
func (h *NativeSources) Close() error {
	if h == nil || h.state == nil {
		return ErrBinding
	}
	s := h.state
	_ = s.refuse()
	s.cleanup.Do(func() {
		s.operation.Lock()
		defer s.operation.Unlock()
		if s.held != nil && s.held.close() != nil {
			s.closeErr = ErrNativeCleanup
		}
		nativeSourceRoots.Lock()
		defer nativeSourceRoots.Unlock()
		if s.closeErr != nil {
			nativeSourceRoots.uncertain = true
			nativeSourceRoots.held[s] = struct{}{}
		} else {
			delete(nativeSourceRoots.held, s)
		}
	})
	return s.closeErr
}
