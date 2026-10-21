// SPDX-License-Identifier: BSD-3-Clause
package installerbinding

import (
	"context"
	"errors"
	"io"
	"slices"
	"sync"

	"github.com/gonz0w/aervium-core/internal/localidentity"
)

var errAuthenticationCleanup = errors.New("installer source cleanup unconfirmed")

// Private acquisition only: these handles establish neither an installer owner
// nor socket/process/cluster/config/lock/database authority. Expectations still
// require independent installation admission. Fixed native construction accepts
// no source paths, openers, credentials or validity callbacks.
type authenticationSources struct{ state *authenticationSourceState }

type authenticationSourceObservation struct {
	directory, file Node
	bytes           int64
}
type authenticationHeldSource interface {
	observe() (authenticationSourceObservation, error)
	readAt([]byte, int64) (int, error)
	close() error
}
type authenticationSourceOps struct {
	root func() (localidentity.Credentials, error)
	open func(context.Context, *Plan, Provenance, int) (authenticationHeldSource, error)
}
type authenticationSourceState struct {
	mu, operation sync.Mutex
	cleanup       sync.Once
	ctx           context.Context
	plan          *Plan
	expected      Provenance
	initial       localidentity.Credentials
	ops           authenticationSourceOps
	held          [2]authenticationHeldSource
	terminal      bool
	closeErr      error
	stop          func() bool
	hookDone      chan struct{}
}

// Retain partial acquisition, pending native reads and uncertain releases even
// if the caller drops every copy. Successful joined cleanup removes the root.
var authenticationSourceRoots = struct {
	sync.Mutex
	held      map[*authenticationSourceState]struct{}
	uncertain bool
}{held: make(map[*authenticationSourceState]struct{})}

func (authenticationSources) String() string     { return "[installer authentication sources redacted]" }
func (s authenticationSources) GoString() string { return s.String() }

// Test substitutions remain private. The fixed native entry passes only native
// operations; unsupported hosts refuse before source acquisition.
func (p *Plan) acquireAuthenticationSources(ctx context.Context, expected Provenance, ops authenticationSourceOps) (*authenticationSources, error) {
	if ctx == nil || ctx.Err() != nil || p == nil || !p.valid || !p.provenance(expected) || ops.root == nil || ops.open == nil {
		return nil, ErrBinding
	}
	// Own the complete selection before any native/test callback. Even callers
	// outside this package can replace an exported *Plan with another valid Plan.
	selected := *p
	p = &selected
	if _, ok := ctx.Deadline(); !ok { // Never invent or renew the caller's budget.
		return nil, ErrBinding
	}
	authenticationSourceRoots.Lock()
	uncertain := authenticationSourceRoots.uncertain
	authenticationSourceRoots.Unlock()
	if uncertain {
		return nil, errAuthenticationCleanup
	}
	initial, err := ops.root()
	if err != nil || !root(initial, initial) || ctx.Err() != nil {
		return nil, ErrBinding
	}
	initial.Groups = slices.Clone(initial.Groups)
	s := &authenticationSourceState{ctx: ctx, plan: p, expected: expected, initial: initial, ops: ops, hookDone: make(chan struct{})}
	s.operation.Lock()
	authenticationSourceRoots.Lock()
	if authenticationSourceRoots.uncertain {
		authenticationSourceRoots.Unlock()
		s.operation.Unlock()
		return nil, errAuthenticationCleanup
	}
	authenticationSourceRoots.held[s] = struct{}{}
	authenticationSourceRoots.Unlock()
	// Publish stop under the state mutex before cancellation may inspect it.
	s.mu.Lock()
	s.stop = context.AfterFunc(ctx, func() {
		defer close(s.hookDone)
		// close records failure in sticky shared state/retained roots; an
		// asynchronous context hook has no caller to receive its return value.
		_ = s.close()
	})
	s.mu.Unlock()
	for i := range s.held {
		if !s.credentials() {
			err = ErrBinding
			break
		}
		// Retain even a partial opener result on error, including a late result
		// after cancellation. Cleanup joins the open before touching its FDs.
		s.held[i], err = ops.open(ctx, p, expected, i)
		if err != nil || s.held[i] == nil {
			err = ErrBinding
			break
		}
	}
	if err == nil {
		err = s.checkLocked()
	}
	accepted := s.complete(err)
	s.operation.Unlock()
	if !accepted {
		if (&authenticationSources{state: s}).close() != nil {
			return nil, errAuthenticationCleanup
		}
		return nil, ErrBinding
	}
	return &authenticationSources{state: s}, nil
}

func (s *authenticationSourceState) live() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	authenticationSourceRoots.Lock()
	uncertain := authenticationSourceRoots.uncertain
	authenticationSourceRoots.Unlock()
	return !s.terminal && s.ctx.Err() == nil && !uncertain
}
func (s *authenticationSourceState) complete(err error) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	authenticationSourceRoots.Lock()
	uncertain := authenticationSourceRoots.uncertain
	authenticationSourceRoots.Unlock()
	if err != nil || s.ctx.Err() != nil || uncertain {
		s.terminal = true
	}
	return !s.terminal
}
func (h *authenticationSources) check() error {
	if h == nil || h.state == nil {
		return ErrBinding
	}
	s := h.state
	if !s.operation.TryLock() { // No queued/retried private operation.
		return ErrBinding
	}
	err := s.checkLocked()
	accepted := s.complete(err)
	s.operation.Unlock()
	if !accepted {
		if h.close() != nil {
			return errAuthenticationCleanup
		}
		return ErrBinding
	}
	return nil
}
func (s *authenticationSourceState) credentials() bool {
	if !s.live() {
		return false
	}
	c, err := s.ops.root()
	return err == nil && root(s.initial, c) && s.live()
}
func (s *authenticationSourceState) observation(i int) (authenticationSourceObservation, error) {
	if !s.live() || s.held[i] == nil {
		return authenticationSourceObservation{}, ErrBinding
	}
	v, err := s.held[i].observe()
	want := s.expected.HBA.Node
	if i == 1 {
		want = s.expected.Ident.Node
	}
	if err != nil || !s.live() || v.directory != s.expected.DataDirectory || v.file != want || v.bytes < 1 || v.bytes > MaxAuthenticationBytes {
		return authenticationSourceObservation{}, ErrBinding
	}
	return v, nil
}
func (s *authenticationSourceState) checkLocked() error {
	if !s.credentials() {
		return ErrBinding
	}
	var data [2][]byte
	var before [2]authenticationSourceObservation
	for i := range s.held {
		v, err := s.observation(i)
		if err != nil {
			return ErrBinding
		}
		before[i] = v
		data[i], err = s.read(i, v.bytes)
		if err != nil {
			return ErrBinding
		}
	}
	if s.plan.CheckAuthenticationSources(s.expected, data[0], data[1]) != nil {
		return ErrBinding
	}
	// Revalidate BOTH complete chains after BOTH reads, then recapture original
	// credentials. A parser/hash match cannot excuse substitution or late work.
	for i := range s.held {
		after, err := s.observation(i)
		if err != nil || after != before[i] {
			return ErrBinding
		}
	}
	if !s.credentials() {
		return ErrBinding
	}
	return nil
}
func (s *authenticationSourceState) read(i int, size int64) ([]byte, error) {
	var b [MaxAuthenticationBytes + 1]byte
	total := 0
	for total < len(b) {
		if !s.credentials() {
			return nil, ErrBinding
		}
		n, err := s.held[i].readAt(b[total:], int64(total))
		if !s.live() || n < 0 || n > len(b)-total || n == 0 && err == nil || err != nil && err != io.EOF {
			return nil, ErrBinding
		}
		total += n
		if total > MaxAuthenticationBytes || int64(total) > size {
			return nil, ErrBinding
		}
		if err == io.EOF {
			if int64(total) != size {
				return nil, ErrBinding
			}
			return slices.Clone(b[:total]), nil
		}
	}
	return nil, ErrBinding
}
func (h *authenticationSources) close() error {
	if h == nil || h.state == nil {
		return ErrBinding
	}
	s := h.state
	err := s.close()
	// Explicit close joins the context hook too; the hook calls only state.close.
	s.mu.Lock()
	stop := s.stop
	s.stop = nil
	s.mu.Unlock()
	if stop != nil && stop() {
		close(s.hookDone)
	}
	<-s.hookDone
	return err
}
func (s *authenticationSourceState) close() error {
	s.mu.Lock()
	s.terminal = true // Invalidate before waiting for a blocked open/read/close.
	s.mu.Unlock()
	s.cleanup.Do(func() {
		s.operation.Lock()
		defer s.operation.Unlock()
		for i := len(s.held) - 1; i >= 0; i-- {
			if s.held[i] != nil && s.held[i].close() != nil {
				s.closeErr = errAuthenticationCleanup
			}
		}
		if s.closeErr == nil {
			authenticationSourceRoots.Lock()
			delete(authenticationSourceRoots.held, s)
			authenticationSourceRoots.Unlock()
		} else {
			authenticationSourceRoots.Lock()
			authenticationSourceRoots.uncertain = true
			authenticationSourceRoots.Unlock()
		}
	})
	authenticationSourceRoots.Lock()
	uncertain := authenticationSourceRoots.uncertain
	authenticationSourceRoots.Unlock()
	if uncertain {
		return errAuthenticationCleanup
	}
	return s.closeErr
}
