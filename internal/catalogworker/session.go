// SPDX-License-Identifier: BSD-3-Clause

package catalogworker

import (
	"context"
	"sync"
	"time"

	"github.com/gonz0w/aervium-core/internal/catalogroles"
)

// Owner is an exclusively held trusted controller boundary, never supplied by
// worker messages. Read/Write operate only stdout/stdin and honor the context;
// they must not reset budgets or deadlines. Finish synchronously joins all I/O,
// Wait and pipes, verifies empty stderr and client cleanup, then independently
// observes server/observer disappearance under this same attempt deadline. A
// graceful=true requires the full normal rollback/close proof as well. False
// requests terminal kill/join, never a successful artifact. Cancellation does
// not permit Finish to return before cleanup is confirmed. On error the caller
// must keep this owner and target custody until confirmed teardown. This package
// supplies no real Owner and a synthetic nil result is not native evidence.
type Owner interface {
	Read(context.Context, []byte) (int, error)
	Write(context.Context, []byte) (int, error)
	Finish(context.Context, int64, bool) error
}

// Session and Rows copies share one terminal state. Methods serialize; the Owner
// must interrupt blocked I/O on context cancellation. No exported process/PID,
// error payload, dynamic SQL, launch path or target configuration is exposed.
type Session struct{ state *state }
type state struct {
	mu            sync.Mutex
	ctx           context.Context
	cancel        context.CancelFunc
	watches       []watch
	cancels       []context.CancelFunc
	owner         Owner
	input         input
	fullInput     fullInput
	full          bool
	pid           int64
	query         int
	current       *rowState
	err, closeErr error
	closed        bool
}

type Rows struct {
	state *state
	row   *rowState
}
type rowState struct {
	query, count int
	columns      []string
	cells        []any
	end, closed  bool
}

type watch struct {
	ctx  context.Context
	stop func() bool
	done chan struct{}
}

var _ catalogroles.Session = (*Session)(nil)
var _ catalogroles.Rows = (*Rows)(nil)

// New transfers a non-nil owner's cleanup obligation even when returning an
// error: close the returned partial Session and retain it on cleanup failure.
// The supplied context begins BEFORE launch, already has a live deadline no
// later than five seconds away and is never renewed here. Ready only conveys a
// private PID; prepared snapshot, real peer and source authority remain trusted
// controller preconditions. Interfaces must not be typed nil.
func New(ctx context.Context, owner Owner) (*Session, error) {
	return newProfileSession(ctx, owner, false)
}
func newProfileSession(ctx context.Context, owner Owner, full bool) (*Session, error) {
	if owner == nil {
		return nil, catalogroles.ErrObservation
	}
	if ctx == nil {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		st := &state{ctx: ctx, cancel: cancel, owner: owner, full: full, err: catalogroles.ErrObservation}
		return &Session{st}, st.err
	}
	attempt, cancel := context.WithCancel(ctx)
	st := &state{ctx: attempt, cancel: cancel, owner: owner, full: full}
	s := &Session{st}
	deadline, ok := attempt.Deadline()
	if !ok || attempt.Err() != nil || time.Until(deadline) <= 0 || time.Until(deadline) > 5*time.Second {
		st.fail(catalogroles.ErrObservation)
		return s, st.err
	}
	f := st.receive()
	if st.err == nil && f.kind == "ready" {
		st.pid = f.pid
	} else {
		st.fail(catalogroles.ErrObservation)
	}
	return s, st.err
}

func (s *state) fail(err error) {
	if s.err == nil || err == catalogroles.ErrCleanup {
		s.err = err
	}
}
func (s *state) live() bool {
	if s.closed {
		return false
	}
	for _, w := range s.watches {
		if w.ctx.Err() != nil {
			s.cancel()
		}
	}
	if s.ctx.Err() != nil {
		s.fail(catalogroles.ErrQuery)
	}
	return s.err == nil && !s.closed
}
func (s *state) receive() frame {
	if !s.live() {
		return frame{}
	}
	var data []byte
	var err error
	if s.full {
		data, err = s.fullInput.line(s.ctx, s.owner)
	} else {
		data, err = s.input.line(s.ctx, s.owner)
	}
	if err != nil {
		s.fail(err)
		return frame{}
	}
	var f frame
	if s.full {
		f, err = parseFull(data, s.query)
	} else {
		f, err = parse(data, s.query)
	}
	if err != nil {
		s.fail(err)
		return frame{}
	}
	if f.kind == "error" {
		err := catalogroles.ErrObservation
		if f.code == "query" {
			err = catalogroles.ErrQuery
		}
		if f.code == "cleanup" {
			err = catalogroles.ErrCleanup
		}
		s.fail(err)
	}
	return f
}
func (s *state) command(c byte) bool {
	if !s.live() {
		return false
	}
	n, err := s.owner.Write(s.ctx, []byte{c})
	if n != 1 || err != nil {
		s.fail(catalogroles.ErrQuery)
	}
	return s.live()
}

func (s *Session) Query(ctx context.Context, sql string) (catalogroles.Rows, error) {
	st := s.state
	st.mu.Lock()
	defer st.mu.Unlock()
	if !st.live() {
		return nil, catalogroles.ErrQuery
	}
	exact, ok := st.queryText()
	if ctx == nil || ctx.Err() != nil || !ok || sql != exact || st.current != nil {
		st.fail(catalogroles.ErrQuery)
		return nil, st.err
	}
	// Tighten the shared attempt if a caller supplies an earlier deadline. A later
	// or absent caller deadline cannot extend it. Cancellation of either context
	// remains terminal for every subsequent operation and every Session copy.
	if d, ok := ctx.Deadline(); ok {
		old, _ := st.ctx.Deadline()
		if d.Before(old) {
			shorter, cancel := context.WithDeadline(st.ctx, d)
			st.ctx = shorter
			st.cancels = append(st.cancels, cancel)
		}
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { st.cancel(); close(done) })
	st.watches = append(st.watches, watch{ctx: ctx, stop: stop, done: done})
	if !st.nextCommand() {
		return nil, st.err
	}
	r := &rowState{query: st.query}
	st.current = r
	rows := &Rows{st, r}
	f := st.receive()
	if st.err != nil || f.kind != "columns" {
		st.fail(catalogroles.ErrObservation)
		return rows, st.err
	}
	r.columns = append([]string(nil), st.queryNames(r.query)...)
	return rows, nil
}

func (r *Rows) Columns() ([]string, error) {
	s := r.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.row.closed || s.current != r.row || !s.live() {
		return nil, catalogroles.ErrQuery
	}
	return append([]string(nil), r.row.columns...), nil
}

func (s *state) next(r *rowState) bool {
	r.cells = nil
	if r.end || r.closed || s.current != r || !s.live() {
		return false
	}
	f := s.receive()
	if s.err != nil {
		return false
	}
	if f.kind == "end" {
		r.end = true
		return false
	}
	if f.kind != "row" || r.count >= s.queryRows(r.query) {
		s.fail(catalogroles.ErrObservation)
		return false
	}
	r.count++
	r.cells = f.cells
	return true
}
func (r *Rows) Next() bool {
	s := r.state
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.next(r.row)
}
func (r *Rows) Scan(dst ...any) error {
	s := r.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.row.closed || s.current != r.row || !s.live() || r.row.cells == nil || len(dst) != len(r.row.cells) {
		s.fail(catalogroles.ErrObservation)
		return s.err
	}
	// Validate all destinations before assigning any, so a failed Scan does not
	// partially populate caller memory. Decoded strings/scalars are detached.
	for _, value := range dst {
		if p, ok := value.(*any); !ok || p == nil {
			s.fail(catalogroles.ErrObservation)
			return s.err
		}
	}
	for i, value := range dst {
		*value.(*any) = r.row.cells[i]
	}
	return nil
}
func (r *Rows) Err() error {
	s := r.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed {
		s.live()
	}
	return s.err
}
func (r *Rows) Close() error {
	s := r.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed {
		s.live()
	}
	if !r.row.closed {
		for s.next(r.row) { /* bounded drain, including unscanned rejection rows */
		}
		r.row.closed = true
		r.row.cells = nil
		if s.current == r.row {
			s.current = nil
			if r.row.end && s.err == nil {
				s.query++
			}
		}
	}
	return s.err
}

func (s *Session) Close() error {
	st := s.state
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.closed {
		return st.closeErr
	}
	graceful := st.live() && st.current == nil && st.query == st.queryCount() && (!st.full || len(st.fullInput.pending) == 0)
	if graceful && st.command('C') {
		f := st.receive()
		graceful = st.err == nil && f.kind == "closed" && st.eof()
	} else {
		graceful = false
	}
	// Owner confirmation is mandatory even on partial startup, protocol error or
	// deadline. A closed marker/EOF never substitutes for independent cleanup.
	finishErr := st.owner.Finish(st.ctx, st.pid, graceful)
	for _, w := range st.watches {
		if w.stop() {
			close(w.done)
		}
		<-w.done
	}
	if !graceful || finishErr != nil || !st.live() {
		st.closeErr = catalogroles.ErrCleanup
	}
	st.closed = true
	if st.closeErr != nil {
		st.fail(catalogroles.ErrCleanup)
	}
	for _, cancel := range st.cancels {
		cancel()
	}
	st.cancel()
	// Keep the owner reachable, including after uncertain cleanup and through
	// all copied handles. There is no timeout/GC/finalizer release or retry.
	return st.closeErr
}
