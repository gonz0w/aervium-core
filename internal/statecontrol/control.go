// SPDX-License-Identifier: BSD-3-Clause
// Package statecontrol implements fixed child-side control transactions. Its
// detached results are not custody, clock, key-freshness, Seal or readiness
// capabilities. The worker must independently own its connection, native route,
// catalog, transport limits, cleanup/child joins and connection-budget slot.
package statecontrol

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strconv"
	"sync"
	"time"

	"github.com/gonz0w/aervium-core/internal/servicephase"
	"github.com/jackc/pgx/v5"
)

var (
	ErrRejected      = errors.New("durable control transaction rejected")
	ErrCommitUnknown = errors.New("durable control commit unconfirmed")
	ErrCleanup       = errors.New("durable control cleanup unconfirmed")
	ErrUnusable      = errors.New("committed durable control result unusable")
)

type Binding struct {
	Environment [16]byte
	Account     [12]byte
}
type KeyLifetime struct {
	ID   [16]byte
	Slot uint16
}
type UTC struct {
	Seconds     int64
	Nanoseconds int32
}
type CommitState uint8

const (
	// NoCommitAttempt says nothing about rollback or reusable cleanup. On
	// ErrCleanup the original transaction/connection may still be open.
	NoCommitAttempt CommitState = iota
	// RolledBack requires an exact ROLLBACK acknowledgement and idle status.
	RolledBack
	Committed
	CommitUnknown
)

type Outcome struct{ Commit CommitState }
type RestartControl struct {
	Binding                              Binding
	ActiveKey                            KeyLifetime
	Attempts                             uint32
	WrappingLifetimes                    uint16
	BootstrapID                          string
	BootstrapGeneration, AllocationFloor uint64
	Watermark                            UTC
}

type session interface {
	exec(context.Context, string, ...any) (string, error)
	query(context.Context, querySpec, ...any) ([][][]byte, error)
	status() byte
	closed() bool
}
type Control struct{ *controlState }
type controlState struct {
	operation        sync.Mutex
	ctx              context.Context
	deadline         time.Time
	binding          Binding
	installer        bool
	session          session
	fresh            *freshState
	runtimeRead      *runtimeReadState
	failed           bool
	streaming        bool
	commitEntered    bool
	dependencyCtx    context.Context
	dependencyCancel context.CancelFunc
}

// Strongly retain the original connection after an unknown transaction outcome.
// Only its original child owner may join/close it; no exported release or later
// count query can repair this component. Process exit ends this retention.
var uncertain = struct {
	sync.Mutex
	held map[*controlState]struct{}
}{held: make(map[*controlState]struct{})}

// NewInstaller/NewWriter do not dial or execute. They accept the future fixed
// child's separately owned bookkeeping/outer connection, never its guard. The
// positive no-advisory-lock predicate independently refuses a borrowed guard.
func NewInstaller(ctx context.Context, conn *pgx.Conn, binding Binding) *Control {
	return newControl(ctx, &pgxSession{conn: conn}, binding, true)
}
func NewWriter(ctx context.Context, conn *pgx.Conn, binding Binding) *Control {
	return newControl(ctx, &pgxSession{conn: conn}, binding, false)
}
func newControl(ctx context.Context, session session, binding Binding, installer bool) *Control {
	c := &Control{controlState: &controlState{ctx: ctx, session: session, binding: binding, installer: installer}}
	if ctx != nil {
		c.deadline, _ = ctx.Deadline()
	}
	c.failed = !validBinding(binding) || session == nil || !live(ctx) || time.Until(c.deadline) > 60*time.Second
	return c
}

func (Binding) String() string            { return "[durable binding redacted]" }
func (KeyLifetime) String() string        { return "[durable key metadata redacted]" }
func (RestartControl) String() string     { return "[durable restart metadata redacted]" }
func (Control) String() string            { return "[durable control redacted]" }
func (v Binding) GoString() string        { return v.String() }
func (v KeyLifetime) GoString() string    { return v.String() }
func (v RestartControl) GoString() string { return v.String() }
func (v Control) GoString() string        { return v.String() }

func live(ctx context.Context) bool {
	if ctx == nil || ctx.Err() != nil {
		return false
	}
	d, ok := ctx.Deadline()
	return ok && time.Now().Before(d)
}
func validBinding(v Binding) bool {
	if v.Environment == ([16]byte{}) {
		return false
	}
	for _, b := range v.Account {
		if b < '0' || b > '9' {
			return false
		}
	}
	return true
}
func validUTC(v UTC) bool {
	return v.Seconds >= 0 && v.Seconds <= 253402300799 && v.Nanoseconds >= 0 && v.Nanoseconds <= 999999999
}
func validKey(v KeyLifetime) bool { return v.ID != ([16]byte{}) && v.Slot >= 1 && v.Slot <= 4096 }
func (c *Control) bound(row [][]byte) bool {
	return len(row) >= 2 && bytes.Equal(row[0], byteaText(c.binding.Environment[:])) && bytes.Equal(row[1], byteaText(c.binding.Account[:]))
}
func byteaText(b []byte) []byte {
	out := make([]byte, 2+hex.EncodedLen(len(b)))
	copy(out, `\x`)
	hex.Encode(out[2:], b)
	return out
}
func bytea(b []byte, size int) ([]byte, bool) {
	if len(b) != 2+2*size || !bytes.HasPrefix(b, []byte(`\x`)) {
		return nil, false
	}
	out := make([]byte, size)
	if _, err := hex.Decode(out, b[2:]); err != nil || !bytes.Equal(byteaText(out), b) {
		return nil, false
	}
	return out, true
}
func decimal(b []byte, max uint64) (uint64, bool) {
	if len(b) == 0 || len(b) > 20 || len(b) > 1 && b[0] == '0' {
		return 0, false
	}
	for _, v := range b {
		if v < '0' || v > '9' {
			return 0, false
		}
	}
	n, e := strconv.ParseUint(string(b), 10, 64)
	return n, e == nil && n <= max
}

func (c *Control) retain() {
	uncertain.Lock()
	uncertain.held[c.controlState] = struct{}{}
	uncertain.Unlock()
}
func (c *Control) release() {
	uncertain.Lock()
	delete(uncertain.held, c.controlState)
	uncertain.Unlock()
}

// execute serializes one original <=5s attempt. There is no automatic retry,
// reconciliation, new cleanup deadline or exported transaction callback.
func (c *Control) execute(body func(context.Context) error) (out Outcome, result error) {
	return c.executeMode(body, false)
}
func (c *Control) executeMode(body func(context.Context) error, streaming bool) (out Outcome, result error) {
	if c == nil || c.controlState == nil || !c.operation.TryLock() {
		return out, ErrRejected
	}
	defer c.operation.Unlock()
	if c.fresh != nil || c.runtimeRead != nil {
		return out, ErrRejected
	}
	if c.failed || !live(c.ctx) || !time.Now().Before(c.currentCeiling()) {
		c.failed = true
		return out, ErrRejected
	}
	if c.session.closed() || c.session.status() != 'I' {
		c.failed = true
		c.retain()
		return out, ErrCleanup
	}
	d := time.Now().Add(5 * time.Second)
	if streaming || c.currentCeiling().Before(d) {
		d = c.currentCeiling()
	}
	ctx, cancel := context.WithDeadline(c.ctx, d)
	defer cancel()
	c.streaming = streaming
	c.commitEntered = false
	defer func() {
		if c.dependencyCancel != nil {
			c.dependencyCancel()
		}
		c.dependencyCtx = nil
		c.dependencyCancel = nil
		c.streaming = false
	}()
	c.retain()
	// Role/flush/guard checks are connection admission metadata, not application
	// state. They occur before BEGIN/account authority or any state mutation.
	rows, e := c.read(ctx, qSession, 'I')
	role := "aervium_runtime"
	if c.installer {
		role = "postgres"
	}
	if e != nil || len(rows) != 1 || string(rows[0][0]) != role || string(rows[0][1]) != role || string(rows[0][2]) != "on" || string(rows[0][3]) != "on" || string(rows[0][4]) != "on" || string(rows[0][5]) != "t" || string(rows[0][6]) != "hex" {
		c.failed = true
		if !c.session.closed() && c.session.status() == 'I' && c.dependencyLive(ctx) && live(c.ctx) && time.Now().Before(c.currentCeiling()) {
			c.release()
			return out, ErrRejected
		}
		return out, ErrCleanup
	}
	tag, e := c.exec(ctx, beginSQL)
	if e != nil || tag != "BEGIN" || c.session.status() != 'T' || c.session.closed() || !c.dependencyLive(ctx) {
		return c.abort(c.currentDependency(ctx))
	}
	// Same attempt, checked positive decimal milliseconds; no setting renews
	// the remaining operation budget or changes durable state.
	settingDeadline := d
	if now := time.Now().Add(5 * time.Second); now.Before(settingDeadline) {
		settingDeadline = now
	}
	ms := time.Until(settingDeadline) / time.Millisecond
	if ms < 1 || ms > 5000 {
		return c.abort(c.currentDependency(ctx))
	}
	for _, name := range []string{"statement_timeout", "lock_timeout"} {
		tag, e = c.exec(ctx, "SET LOCAL "+name+" = '"+strconv.FormatInt(int64(ms), 10)+"ms'")
		if e != nil || tag != "SET" || c.session.status() != 'T' || !c.dependencyLive(ctx) || c.session.closed() {
			return c.abort(c.currentDependency(ctx))
		}
	}
	if e = body(ctx); e != nil || !c.dependencyLive(ctx) || c.session.closed() || c.session.status() != 'T' {
		return c.abort(c.currentDependency(ctx))
	}
	// pgx5.11 dbTx.Commit discards tags other than ROLLBACK and may auto-close
	// on failure. Use the original Conn's fixed COMMIT and check exact proof.
	tag, e = c.exec(ctx, "COMMIT")
	if !c.commitEntered {
		return c.abort(c.currentDependency(ctx))
	}
	if e == nil && tag == "ROLLBACK" && c.session.status() == 'I' && !c.session.closed() {
		c.failed = true
		if !c.dependencyLive(ctx) || !live(c.ctx) || !time.Now().Before(c.currentCeiling()) {
			out.Commit = CommitUnknown
			return out, ErrCleanup
		}
		c.release()
		out.Commit = RolledBack
		return out, ErrRejected
	}
	if e != nil || tag != "COMMIT" || c.session.status() != 'I' || c.session.closed() {
		c.failed = true
		out.Commit = CommitUnknown
		return out, ErrCommitUnknown
	}
	out.Commit = Committed
	if !c.dependencyLive(ctx) || !live(c.ctx) || !time.Now().Before(c.currentCeiling()) {
		c.failed = true
		return out, ErrUnusable
	}
	c.release()
	return out, nil
}
func (c *Control) abort(ctx context.Context) (Outcome, error) {
	c.failed = true
	if !live(ctx) || c.session.closed() {
		return Outcome{}, ErrCleanup
	}
	// Even an idle observation after a failed BEGIN is not an acknowledgement.
	// Require one exact original ROLLBACK/idle result; never infer abort from a
	// possibly stale status byte or pgx auto-close.
	if c.session.status() != 'I' && c.session.status() != 'T' && c.session.status() != 'E' {
		return Outcome{}, ErrCleanup
	}
	tag, err := c.session.exec(ctx, "ROLLBACK")
	if err != nil || tag != "ROLLBACK" || c.session.status() != 'I' || c.session.closed() || !live(ctx) || !live(c.ctx) || !time.Now().Before(c.currentCeiling()) {
		return Outcome{}, ErrCleanup
	}
	c.release()
	return Outcome{Commit: RolledBack}, ErrRejected
}
func (c *Control) read(ctx context.Context, q querySpec, status byte, args ...any) ([][][]byte, error) {
	if !live(ctx) || c.session.closed() || c.session.status() != status {
		return nil, ErrRejected
	}
	work, err := c.nextDependency(ctx)
	if err != nil {
		return nil, ErrRejected
	}
	if c.streaming && status == 'T' && c.refreshTimeouts(work) != nil {
		return nil, ErrRejected
	}
	rows, err := c.session.query(work, q, args...)
	if err != nil || !live(work) || !live(ctx) || c.session.closed() || c.session.status() != status || len(rows) > q.max {
		return nil, ErrRejected
	}
	for _, row := range rows {
		if len(row) != len(q.columns) {
			return nil, ErrRejected
		}
		for i, b := range row {
			if b == nil && !columnNullable(q, i) || len(b) > q.columns[i].width {
				return nil, ErrRejected
			}
		}
	}
	return rows, nil
}
func (c *Control) manifest(ctx context.Context) error {
	rows, e := c.read(ctx, qManifest, 'T')
	if e != nil || len(rows) != 1 {
		return ErrRejected
	}
	for _, v := range rows[0][:15] {
		if string(v) != "1" {
			return ErrRejected
		}
	}
	if string(rows[0][15]) != `\x3dc3fc8cf89d01876cbb688bd6e4e9fc52238e06e62299fb03b54b23490090d8` {
		return ErrRejected
	}
	return nil
}

func (c *Control) RegisterFresh(key KeyLifetime, at UTC) (Outcome, error) {
	if c == nil || c.controlState == nil || !c.installer || !validKey(key) || !validUTC(at) {
		return Outcome{}, ErrRejected
	}
	return c.execute(func(ctx context.Context) error {
		if c.manifest(ctx) != nil {
			return ErrRejected
		}
		rows, e := c.read(ctx, qEmpty, 'T')
		if e != nil || len(rows) != 1 {
			return ErrRejected
		}
		for _, v := range rows[0] {
			if string(v) != "f" {
				return ErrRejected
			}
		}
		env, account, id := c.binding.Environment[:], c.binding.Account[:], key.ID[:]
		for _, step := range []struct {
			sql  string
			args []any
		}{
			{insertAnchor, []any{env, account}}, {insertWatermark, []any{env, account, at.Seconds, at.Nanoseconds}},
			{insertLifetime, []any{env, account, id, int32(key.Slot)}}, {insertAttempt, []any{env, account, id}},
		} {
			if !live(ctx) {
				return ErrRejected
			}
			tag, e := c.session.exec(ctx, step.sql, step.args...)
			if e != nil || tag != "INSERT 0 1" || c.session.status() != 'T' || c.session.closed() || !live(ctx) {
				return ErrRejected
			}
		}
		rows, e = c.read(ctx, qRegistration, 'T')
		if e != nil || len(rows) != 1 || !c.bound(rows[0]) || !bytes.Equal(rows[0][2], byteaText(id)) || string(rows[0][3]) != strconv.Itoa(int(key.Slot)) || string(rows[0][4]) != "0" || string(rows[0][5]) != strconv.FormatInt(at.Seconds, 10) || string(rows[0][6]) != strconv.FormatInt(int64(at.Nanoseconds), 10) {
			return ErrRejected
		}
		return nil
	})
}

func (c *Control) AdvanceTime(at UTC) (UTC, Outcome, error) {
	if c == nil || c.controlState == nil || !validUTC(at) {
		return UTC{}, Outcome{}, ErrRejected
	}
	out, e := c.execute(func(ctx context.Context) error {
		if c.manifest(ctx) != nil {
			return ErrRejected
		}
		rows, e := c.read(ctx, qAdvance, 'T', c.binding.Environment[:], c.binding.Account[:], at.Seconds, at.Nanoseconds)
		if e != nil || len(rows) != 1 || !c.bound(rows[0]) || string(rows[0][2]) != strconv.FormatInt(at.Seconds, 10) || string(rows[0][3]) != strconv.FormatInt(int64(at.Nanoseconds), 10) {
			return ErrRejected
		}
		return nil
	})
	if e != nil {
		return UTC{}, out, e
	}
	return at, out, nil
}
func (c *Control) ReserveAttempt(key [16]byte) (uint32, Outcome, error) {
	if c == nil || c.controlState == nil || key == ([16]byte{}) {
		return 0, Outcome{}, ErrRejected
	}
	var ordinal uint32
	out, e := c.execute(func(ctx context.Context) error {
		if c.manifest(ctx) != nil {
			return ErrRejected
		}
		rows, e := c.read(ctx, qReserve, 'T', c.binding.Environment[:], c.binding.Account[:], key[:])
		if e != nil || len(rows) != 1 || !c.bound(rows[0]) || !bytes.Equal(rows[0][2], byteaText(key[:])) {
			return ErrRejected
		}
		n, ok := decimal(rows[0][3], 16777216)
		if !ok || n == 0 || n > 16777216 {
			return ErrRejected
		}
		ordinal = uint32(n)
		return nil
	})
	if e != nil {
		return 0, out, e
	}
	return ordinal, out, nil
}

// LoadRestartControl locks the original anchor BEFORE reloading control rows.
// Missing account state (including registration-only state) refuses. The live
// bootstrap user may have been deleted; only its immutable original lifetime is
// required here. Full history/live/audit/endpoint/envelope hydration is separate.
func (c *Control) LoadRestartControl() (RestartControl, Outcome, error) {
	var result RestartControl
	if c == nil || c.controlState == nil {
		return result, Outcome{}, ErrRejected
	}
	out, e := c.execute(func(ctx context.Context) error { var err error; result, err = c.loadRestart(ctx); return err })
	if e != nil {
		return RestartControl{}, out, e
	}
	return result, out, nil
}
func (c *Control) loadRestart(ctx context.Context) (RestartControl, error) {
	var result RestartControl
	env, account := c.binding.Environment[:], c.binding.Account[:]
	rows, e := c.read(ctx, qAnchor, 'T')
	if e != nil || len(rows) != 1 || !c.bound(rows[0]) || string(rows[0][2]) != "1" {
		return RestartControl{}, ErrRejected
	}
	if c.manifest(ctx) != nil {
		return RestartControl{}, ErrRejected
	}
	rows, e = c.read(ctx, qAccount, 'T')
	if e != nil || len(rows) != 1 || !c.bound(rows[0]) || string(rows[0][3]) != "1" {
		return RestartControl{}, ErrRejected
	}
	result.Binding = c.binding
	result.BootstrapID = string(rows[0][2])
	active, ok := bytea(rows[0][4], 16)
	if !ok || bytes.Equal(active, make([]byte, 16)) {
		return RestartControl{}, ErrRejected
	}
	copy(result.ActiveKey.ID[:], active)
	floor, ok := bytea(rows[0][5], 8)
	if !ok {
		return RestartControl{}, ErrRejected
	}
	result.AllocationFloor = binary.BigEndian.Uint64(floor)
	rows, e = c.read(ctx, qBootstrap, 'T', result.BootstrapID)
	if e != nil || len(rows) != 1 || !c.bound(rows[0]) || string(rows[0][2]) != result.BootstrapID || string(rows[0][3]) != "1" {
		return RestartControl{}, ErrRejected
	}
	generation, ok := bytea(rows[0][4], 8)
	if !ok {
		return RestartControl{}, ErrRejected
	}
	result.BootstrapGeneration = binary.BigEndian.Uint64(generation)
	g, ok := bootstrapGeneration(result.BootstrapID)
	if !ok || g == 0 || g != result.BootstrapGeneration || g > result.AllocationFloor {
		return RestartControl{}, ErrRejected
	}
	rows, e = c.read(ctx, qHistoryFloor, 'T', env, account)
	if e != nil || len(rows) != 1 || string(rows[0][2]) != "t" {
		return RestartControl{}, ErrRejected
	}
	total, ok := decimal(rows[0][0], 65536)
	if !ok || total == 0 {
		return RestartControl{}, ErrRejected
	}
	matched, ok := decimal(rows[0][1], 65536)
	if !ok || matched != total {
		return RestartControl{}, ErrRejected
	}
	maximum, ok := bytea(rows[0][3], 8)
	if !ok || binary.BigEndian.Uint64(maximum) > result.AllocationFloor {
		return RestartControl{}, ErrRejected
	}
	rows, e = c.read(ctx, qLifetimes, 'T')
	if e != nil || len(rows) < 1 || len(rows) > 4096 {
		return RestartControl{}, ErrRejected
	}
	ids := make(map[[16]byte]bool)
	var slots [4097]bool
	found := false
	for _, row := range rows {
		if !c.bound(row) {
			return RestartControl{}, ErrRejected
		}
		raw, ok := bytea(row[2], 16)
		if !ok {
			return RestartControl{}, ErrRejected
		}
		var id [16]byte
		copy(id[:], raw)
		slot, ok := decimal(row[3], 4096)
		if !ok || slot == 0 || slot > 4096 || id == ([16]byte{}) || ids[id] || slots[slot] {
			return RestartControl{}, ErrRejected
		}
		ids[id], slots[slot] = true, true
		count, ok := decimal(row[4], 16777216)
		if !ok || count > 16777216 {
			return RestartControl{}, ErrRejected
		}
		if id == result.ActiveKey.ID {
			found = true
			result.ActiveKey.Slot = uint16(slot)
			result.Attempts = uint32(count)
		}
	}
	if !found {
		return RestartControl{}, ErrRejected
	}
	lifetimeCount := len(rows)
	if lifetimeCount < 1 || lifetimeCount > 4096 {
		return RestartControl{}, ErrRejected
	}
	result.WrappingLifetimes = uint16(lifetimeCount)
	rows, e = c.read(ctx, qWatermark, 'T')
	if e != nil || len(rows) != 1 || !c.bound(rows[0]) {
		return RestartControl{}, ErrRejected
	}
	sec, ok := decimal(rows[0][2], 253402300799)
	if !ok || sec > 253402300799 {
		return RestartControl{}, ErrRejected
	}
	nano, ok := decimal(rows[0][3], 999999999)
	if !ok || nano > 999999999 {
		return RestartControl{}, ErrRejected
	}
	result.Watermark = UTC{Seconds: int64(sec), Nanoseconds: int32(nano)}
	return result, nil
}

func bootstrapGeneration(id string) (uint64, bool) {
	if len(id) != 21 || id[:4] != "AIDA" {
		return 0, false
	}
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	var values [17]byte
	for i := range values {
		found := false
		for j := byte(0); j < 32; j++ {
			if id[4+i] == alphabet[j] {
				values[i] = j
				found = true
				break
			}
		}
		if !found {
			return 0, false
		}
	}
	var g uint64
	for bit := 0; bit < 64; bit++ {
		g = g<<1 | uint64(values[bit/5]>>uint(4-bit%5)&1)
	}
	return g, true
}

// The stable service context is scheduling only. Idle has no admitted SQL
// interval; each dependency still captures its own original fixed deadline.
func (c *Control) currentCeiling() time.Time {
	if c == nil || c.controlState == nil {
		return time.Time{}
	}
	if phase := servicephase.From(c.ctx); phase != nil {
		p, _, d, ok := phase.Snapshot()
		if !ok || p == servicephase.Idle || p == servicephase.Failed {
			return time.Time{}
		}
		return d
	}
	return c.deadline
}
