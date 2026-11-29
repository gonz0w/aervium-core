// SPDX-License-Identifier: BSD-3-Clause
package installerbinding

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/localidentity"
)

// All callbacks here are synthetic memory operations: no files, kernel queries,
// socket, child, SQL, credentials or native constructor is executed.
type nativeTestHeld struct {
	observation nativeSourceObservation
	data        [4][]byte
	observes    int
	reads       int
	closes      int
	onObserve   func()
	onContext   func(context.Context)
	onRead      func(int, []byte, int64) (int, error)
	onClose     func() error
}

type nativeTestLaggedDeadline struct {
	context.Context
	deadline time.Time
}

func (c nativeTestLaggedDeadline) Deadline() (time.Time, bool) { return c.deadline, true }

func (h *nativeTestHeld) observe(ctx context.Context) (nativeSourceObservation, error) {
	if h.onContext != nil {
		h.onContext(ctx)
	}
	h.observes++
	if h.onObserve != nil {
		h.onObserve()
	}
	return h.observation, nil
}
func (h *nativeTestHeld) readAt(ctx context.Context, which int, b []byte, offset int64) (int, error) {
	if h.onContext != nil {
		h.onContext(ctx)
	}
	h.reads++
	if h.onRead != nil {
		return h.onRead(which, b, offset)
	}
	return bytes.NewReader(h.data[which]).ReadAt(b, offset)
}
func (h *nativeTestHeld) close() error {
	h.closes++
	if h.onClose != nil {
		return h.onClose()
	}
	return nil
}

func nativeTestProcessBytes() []byte {
	b := make([]byte, 1088)
	le := binary.LittleEndian
	le.PutUint32(b[:4], 1088)
	le.PutUint32(b[72:76], 49152)
	for _, off := range []int{168, 172, 176, 180, 184, 192} {
		le.PutUint32(b[off:off+4], 770)
	}
	le.PutUint16(b[188:190], 1)
	le.PutUint64(b[336:344], 1600000000)
	le.PutUint64(b[344:352], 123456)
	b[388] = 3
	return b
}

func nativeTestFixture(t *testing.T) (*Plan, *nativeTestHeld, nativeSourceOps) {
	t.Helper()
	p := clusterFormatTestPlan()
	p.values.Database.Name = "aervium_lab"
	p.values.Owners.PostgresUID, p.values.Owners.SocketGID = 770, 20004
	r, _ := p.Route()
	node := func(inode uint64, kind Kind, mode uint16, group uint32) Node {
		return Node{Device: 2, Inode: inode, UID: 770, GID: group, Kind: kind, Mode: mode, Links: 1}
	}
	h := &nativeTestHeld{observation: nativeSourceObservation{
		data: node(10, Directory, 0700, 770), global: node(11, Directory, 0700, 770), control: node(12, Regular, 0600, 770),
		pid: node(13, Regular, 0600, 770), hba: node(14, Regular, 0600, 770), ident: node(15, Regular, 0600, 770),
		socketDirectory: node(16, Directory, 0750, 20004), socket: node(17, Socket, 0770, 20004),
	}, data: [4][]byte{clusterFormatTestControl(), clusterFormatTestPIDBytes(clusterFormatTestPID()), []byte(r.HBARule), []byte(r.IdentRule)}}
	for i, b := range h.data {
		h.observation.sizes[i] = int64(len(b))
	}
	ops := nativeSourceOps{
		root: func() (localidentity.Credentials, error) {
			return localidentity.Credentials{Groups: []uint32{0, 6}}, nil
		},
		open: func(context.Context, context.Context, *Plan, localidentity.Credentials) (nativeHeldSources, error) {
			return h, nil
		},
		process: func(_ context.Context, pid, uid, gid uint32) (nativeProcessIdentity, error) {
			return parseNativeProcess(nativeTestProcessBytes(), pid, uid, gid)
		},
	}
	return p, h, ops
}

func nativeTestContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestNativeSourcesPureCurrentInstallation(t *testing.T) {
	p, held, ops := nativeTestFixture(t)
	h := newNativeSources(p, ops)
	// Freeze selection before the opener or any credential callback.
	opsPlan := h.state.plan
	p.values.Database.DataDir = "/foreign"
	if err := h.Open(nativeTestContext(t)); err != nil {
		t.Fatal(err)
	}
	first, err := h.Snapshot()
	if err != nil || first.Postmaster.PID != 49152 || first.Postmaster.Start != 1600000000123456 || first.SystemIdentifier != 0x0102030405060708 || first.HBA.Line != 1 || first.Ident.Line != 1 || h.state.plan != opsPlan {
		t.Fatal("original native observations did not bind")
	}
	first.HBA.Record = "detached replacement"
	// Valid checkpoint/control contents change while stable native metadata and
	// system identifier remain equal. No whole-control digest is frozen.
	binary.LittleEndian.PutUint64(held.data[0][24:32], 1800000000)
	binary.LittleEndian.PutUint64(held.data[0][32:40], 0xabcdef00)
	binary.LittleEndian.PutUint32(held.data[0][292:296], clusterFormatTestCRC(held.data[0][:292]))
	if h.Check() != nil {
		t.Fatal("valid checkpoint evolution refused")
	}
	again, err := h.Snapshot()
	if err != nil || again.HBA.Record == first.HBA.Record {
		t.Fatal("detached metadata changed retained authority")
	}
	copy := *h
	if h.Close() != nil || copy.Close() != nil || held.closes != 1 || copy.Check() != ErrBinding || h.Open(nativeTestContext(t)) != ErrBinding {
		t.Fatal("copies did not share terminal joined cleanup")
	}
}

func TestNativeSourcesPureBeforeEffects(t *testing.T) {
	for _, name := range []string{"nil", "no-deadline", "too-long", "cancelled", "mixed-root", "capture-error", "missing-plan"} {
		t.Run(name, func(t *testing.T) {
			p, held, ops := nativeTestFixture(t)
			ctx := nativeTestContext(t)
			switch name {
			case "nil":
				ctx = nil
			case "no-deadline":
				ctx = context.Background()
			case "too-long":
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(context.Background(), 61*time.Second)
				defer cancel()
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "mixed-root":
				ops.root = func() (localidentity.Credentials, error) {
					return localidentity.Credentials{SavedUID: 1, Groups: []uint32{0}}, nil
				}
			case "capture-error":
				ops.root = func() (localidentity.Credentials, error) { return localidentity.Credentials{}, errors.New("PRIVATE") }
			case "missing-plan":
				p = nil
			}
			opened := false
			ops.open = func(context.Context, context.Context, *Plan, localidentity.Credentials) (nativeHeldSources, error) {
				opened = true
				return held, nil
			}
			h := newNativeSources(p, ops)
			if h.Open(ctx) != ErrBinding || opened || h.Close() != nil || held.closes != 0 {
				t.Fatal("invalid admission reached source effects")
			}
		})
	}
}

func TestNativeSourcesPureChangeAndLateWorkRefuse(t *testing.T) {
	for _, name := range []string{"pid-content", "hba-content", "ident-content", "control-id", "control-crc", "node", "size", "process-start", "process-group", "credentials", "cancel-read", "read-error", "read-zero", "read-growth", "post-read-edge", "post-read-process"} {
		t.Run(name, func(t *testing.T) {
			p, held, ops := nativeTestFixture(t)
			ctx, cancel := context.WithCancel(nativeTestContext(t))
			defer cancel()
			originalProcess := ops.process
			changed := false
			ops.process = func(ctx context.Context, pid, uid, gid uint32) (nativeProcessIdentity, error) {
				v, e := originalProcess(ctx, pid, uid, gid)
				if changed && name == "process-start" {
					v.process.Start++
				}
				if changed && name == "process-group" {
					v.groups[1], v.count = 42, 2
				}
				return v, e
			}
			h := newNativeSources(p, ops)
			if h.Open(ctx) != nil {
				t.Fatal("synthetic initial admission failed")
			}
			changed = true
			switch name {
			case "pid-content":
				held.data[1][0] = '5'
			case "hba-content":
				held.data[2] = append(held.data[2], []byte("# changed\n")...)
			case "ident-content":
				held.data[3][0] = 'x'
			case "control-id":
				binary.LittleEndian.PutUint64(held.data[0][:8], 55)
				binary.LittleEndian.PutUint32(held.data[0][292:296], clusterFormatTestCRC(held.data[0][:292]))
			case "control-crc":
				held.data[0][42] ^= 1
			case "node":
				held.observation.hba.Inode++
			case "size":
				held.observation.sizes[1]++
			case "credentials":
				h.state.ops.root = func() (localidentity.Credentials, error) {
					return localidentity.Credentials{Groups: []uint32{0, 7}}, nil
				}
			case "cancel-read", "read-error", "read-zero", "read-growth":
				held.onRead = func(int, []byte, int64) (int, error) {
					switch name {
					case "cancel-read":
						cancel()
						return 0, io.EOF
					case "read-zero":
						return 0, nil
					case "read-growth":
						return MaxAuthenticationBytes + 2, nil
					default:
						return 0, errors.New("PRIVATE")
					}
				}
			case "post-read-edge":
				held.onObserve = func() {
					if held.observes%2 == 0 {
						held.observation.socket.Inode++
					}
				}
			case "post-read-process":
				calls := 0
				h.state.ops.process = func(ctx context.Context, pid, uid, gid uint32) (nativeProcessIdentity, error) {
					v, e := originalProcess(ctx, pid, uid, gid)
					calls++
					if calls == 2 {
						v.process.Start++
					}
					return v, e
				}
			}
			if h.Check() != ErrBinding || held.closes != 0 || h.Check() != ErrBinding {
				t.Fatal("changed/late work admitted or sources released before parent DB join")
			}
			if h.Close() != nil || held.closes != 1 {
				t.Fatal("original cleanup not joined")
			}
		})
	}
}

func TestNativeSourcesPurePartialAndUncertainCleanup(t *testing.T) {
	p, held, ops := nativeTestFixture(t)
	ops.open = func(context.Context, context.Context, *Plan, localidentity.Credentials) (nativeHeldSources, error) {
		return held, errors.New("PRIVATE")
	}
	h := newNativeSources(p, ops)
	if h.Open(nativeTestContext(t)) != ErrBinding || held.closes != 0 || h.Close() != nil || held.closes != 1 {
		t.Fatal("partial source custody lost")
	}
	p, held, ops = nativeTestFixture(t)
	held.onClose = func() error { return errors.New("PRIVATE") }
	h = newNativeSources(p, ops)
	if h.Open(nativeTestContext(t)) != nil {
		t.Fatal("synthetic open refused")
	}
	t.Cleanup(func() {
		// Only these simulated handles are retired; no actual FD exists here.
		nativeSourceRoots.Lock()
		delete(nativeSourceRoots.held, h.state)
		nativeSourceRoots.uncertain = false
		nativeSourceRoots.Unlock()
	})
	firstClose, secondClose := h.Close(), h.Close()
	if firstClose != ErrNativeCleanup || secondClose != ErrNativeCleanup || held.closes != 1 {
		t.Fatal("unconfirmed original close retried or hidden")
	}
	nativeSourceRoots.Lock()
	_, retained := nativeSourceRoots.held[h.state]
	nativeSourceRoots.Unlock()
	next := newNativeSources(p, ops)
	if !retained || next.Open(nativeTestContext(t)) != ErrNativeCleanup || next.Close() != nil {
		t.Fatal("unknown cleanup did not retain root and refuse successor")
	}
}

func TestNativeSourcesPureCloseJoinsOriginalOperation(t *testing.T) {
	p, held, ops := nativeTestFixture(t)
	h := newNativeSources(p, ops)
	if h.Open(nativeTestContext(t)) != nil {
		t.Fatal("synthetic open refused")
	}
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	held.onRead = func(which int, b []byte, offset int64) (int, error) {
		once.Do(func() { close(entered); <-release })
		return bytes.NewReader(held.data[which]).ReadAt(b, offset)
	}
	checked, closed := make(chan error, 1), make(chan error, 1)
	go func() { checked <- h.Check() }()
	<-entered
	go func() { closed <- h.Close() }()
	limit := time.Now().Add(time.Second)
	for {
		h.state.mu.Lock()
		terminal := h.state.terminal
		h.state.mu.Unlock()
		if terminal {
			break
		}
		if time.Now().After(limit) {
			close(release)
			t.Fatal("close did not invalidate before joining")
		}
		runtime.Gosched()
	}
	select {
	case <-closed:
		close(release)
		t.Fatal("close reported success with original read still pending")
	default:
	}
	close(release)
	if <-checked != ErrBinding || <-closed != nil || held.closes != 1 || h.Close() != nil {
		t.Fatal("operation and original close were not joined exactly once")
	}
}

func TestNativeSourcesPureProcessABI(t *testing.T) {
	b := nativeTestProcessBytes()
	want, err := parseNativeProcess(b, 49152, 770, 770)
	if err != nil || want.process.Start != 1600000000123456 {
		t.Fatal("source-derived process vector refused")
	}
	for _, state := range []byte{2, 3, 6, 7} {
		b[388] = state
		if got, err := parseNativeProcess(b, 49152, 770, 770); err != nil || got != want {
			t.Fatal("ordinary process scheduling state was frozen")
		}
	}
	for _, tt := range []struct {
		off, width int
		value      uint64
	}{
		{0, 4, 1087}, {4, 4, 1}, {72, 4, 49153}, {168, 4, 0}, {172, 4, 771}, {176, 4, 771},
		{180, 4, 771}, {184, 4, 771}, {192, 4, 771}, {188, 2, 0}, {188, 2, 17}, {588, 4, 0x80000000},
		{336, 8, 0}, {336, 8, math.MaxUint64}, {336, 8, math.MaxUint64/1000000 + 1}, {344, 8, 1000000},
		{388, 1, 0}, {388, 1, 1}, {388, 1, 4}, {388, 1, 5}, {388, 1, 8},
	} {
		t.Run(fmt.Sprintf("offset%d-value%d", tt.off, tt.value), func(t *testing.T) {
			changed := bytes.Clone(b)
			switch tt.width {
			case 1:
				changed[tt.off] = byte(tt.value)
			case 2:
				binary.LittleEndian.PutUint16(changed[tt.off:], uint16(tt.value))
			case 4:
				binary.LittleEndian.PutUint32(changed[tt.off:], uint32(tt.value))
			case 8:
				binary.LittleEndian.PutUint64(changed[tt.off:], tt.value)
			}
			if got, err := parseNativeProcess(changed, 49152, 770, 770); err != ErrBinding || got != (nativeProcessIdentity{}) {
				t.Fatal("malformed/mismatched original process admitted")
			}
		})
	}
	for _, bytes := range [][]byte{nil, b[:1087], append(bytes.Clone(b), 0)} {
		if _, err := parseNativeProcess(bytes, 49152, 770, 770); err != ErrBinding {
			t.Fatal("unbounded process response admitted")
		}
	}
}

func TestNativeSourcesPureSocketACLAndAliases(t *testing.T) {
	a := authenticationACL{max: 254, count: 3}
	for i, tag := range [...]uint32{1, 4, 0x40} {
		a.entries[i] = authenticationACLEntry{tag: tag, id: math.MaxUint32, typ: 0x100}
	}
	a.entries[0].perm, a.entries[1].perm = 0xffff&^0x6, 0x39
	if !nativeSourceSocketACLSafe(a) {
		t.Fatal("fixed socket ACL refused")
	}
	for _, which := range []int{1, 2} {
		changed := a
		changed.entries[which].perm |= 0x10000
		if nativeSourceSocketACLSafe(changed) {
			t.Fatal("unrecognized socket privilege admitted")
		}
	}
	changed := a
	changed.entries[1].perm &^= 1
	if nativeSourceSocketACLSafe(changed) {
		t.Fatal("missing socket group access admitted")
	}
	p, held, _ := nativeTestFixture(t)
	for _, edit := range []func(*nativeSourceObservation){
		func(v *nativeSourceObservation) { v.global.Inode = v.data.Inode },
		func(v *nativeSourceObservation) { v.pid.Inode = v.control.Inode },
		func(v *nativeSourceObservation) { v.hba.Inode = v.socketDirectory.Inode },
		func(v *nativeSourceObservation) { v.socket.Inode = v.ident.Inode },
	} {
		v := held.observation
		edit(&v)
		if nativeObservationValid(p, v) {
			t.Fatal("aliased original source admitted")
		}
	}
}

func TestNativeSourcesPureProcessTaintAndTransitionFlags(t *testing.T) {
	for _, tt := range []struct {
		name string
		flag uint64
	}{
		{"set-id-taint", 0x00000100},
		{"traced", 0x00000800},
		{"exiting", 0x00002000},
		{"killed", 0x00008000},
		{"in-exec", 0x04000000},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b := nativeTestProcessBytes()
			// Triplets still match and ki_stat is sleeping: the flags must
			// independently reject taint/transitions rather than trust those.
			binary.LittleEndian.PutUint64(b[368:376], tt.flag|0x10004001)
			if got, err := parseNativeProcess(b, 49152, 770, 770); err != ErrBinding || got != (nativeProcessIdentity{}) {
				t.Fatal("tainted/transient original process admitted")
			}
		})
	}
	b := nativeTestProcessBytes()
	want, err := parseNativeProcess(b, 49152, 770, 770)
	if err != nil {
		t.Fatal(err)
	}
	// P_ADVLOCK, P_EXEC (has exec'd, not in exec), P_INMEM and unrelated
	// scheduler/accounting flags may change without changing this identity.
	for _, flags := range []uint64{0x00000001, 0x00004000, 0x10000000, 0x00210080, 0x10004001} {
		binary.LittleEndian.PutUint64(b[368:376], flags)
		if got, err := parseNativeProcess(b, 49152, 770, 770); err != nil || got != want {
			t.Fatal("ordinary process flags frozen as identity")
		}
	}
}

func TestNativeSourcesPureOriginalAndAttemptBudgets(t *testing.T) {
	// Model a scheduler-delayed context timer: Err still nil after the actual
	// deadline. This predicate is also used by native open/read/process loops.
	lagged := nativeTestLaggedDeadline{Context: context.Background(), deadline: time.Now().Add(-time.Second)}
	if lagged.Err() != nil || nativeContextLive(lagged) || nativeContextLive(context.Background()) {
		t.Fatal("wall deadline was delegated solely to timer notification")
	}
	for _, originalDuration := range []time.Duration{2 * time.Second, 30 * time.Second} {
		t.Run(originalDuration.String(), func(t *testing.T) {
			p, held, ops := nativeTestFixture(t)
			original, cancel := context.WithTimeout(context.Background(), originalDuration)
			defer cancel()
			originalDeadline, _ := original.Deadline()
			var operation context.Context
			var first context.Context
			assertAttempt := func(ctx context.Context) {
				t.Helper()
				deadline, ok := ctx.Deadline()
				if !ok || ctx == original || ctx.Err() != nil || deadline.After(originalDeadline) || time.Until(deadline) > 5*time.Second || operation != nil && operation != ctx {
					t.Fatal("dependency renewed or replaced the operation budget")
				}
				operation = ctx
			}
			held.onContext = assertAttempt
			ops.open = func(lifetime, attempt context.Context, _ *Plan, _ localidentity.Credentials) (nativeHeldSources, error) {
				if lifetime != original {
					t.Fatal("attempt replaced retained original lifetime")
				}
				assertAttempt(attempt)
				first = attempt
				return held, nil
			}
			process := ops.process
			ops.process = func(ctx context.Context, pid, uid, gid uint32) (nativeProcessIdentity, error) {
				assertAttempt(ctx)
				return process(ctx, pid, uid, gid)
			}
			h := newNativeSources(p, ops)
			if h.Open(original) != nil || first.Err() != context.Canceled || original.Err() != nil || h.state.ctx != original {
				t.Fatal("original lifetime was shortened by initial attempt cleanup")
			}
			operation = nil
			if h.Check() != nil || operation == first || operation.Err() != context.Canceled || original.Err() != nil || h.state.ctx != original || h.Close() != nil {
				t.Fatal("next operation renewed original lifetime or reused finished attempt")
			}
		})
	}
}

func TestNativeSourcesPureExpiredAttemptAndLateReady(t *testing.T) {
	for _, phase := range []string{"already-expired", "capture", "first-observe", "read", "first-process", "last-observe", "last-process"} {
		t.Run(phase, func(t *testing.T) {
			p, held, ops := nativeTestFixture(t)
			h := newNativeSources(p, ops)
			original := nativeTestContext(t)
			if h.Open(original) != nil {
				t.Fatal("synthetic initial admission failed")
			}
			defer func() {
				if h.Close() != nil {
					t.Error("synthetic cleanup failed")
				}
			}()
			// Cancel only the inspected attempt to model an expired dependency
			// returning ready, without sleeping or cancelling original lifetime.
			attempt, cancel := context.WithCancel(original)
			defer cancel()
			if phase == "already-expired" {
				cancel()
				expired, stop := context.WithDeadline(original, time.Now().Add(-time.Second))
				defer stop()
				attempt = expired
			}
			switch phase {
			case "capture":
				h.state.ops.root = func() (localidentity.Credentials, error) {
					cancel()
					return localidentity.Credentials{Groups: []uint32{0, 6}}, nil
				}
			case "first-observe", "last-observe":
				calls := 0
				held.onObserve = func() {
					calls++
					if phase == "first-observe" || calls == 2 {
						cancel()
					}
				}
			case "read":
				held.onRead = func(which int, b []byte, off int64) (int, error) {
					cancel()
					return bytes.NewReader(held.data[which]).ReadAt(b, off)
				}
			case "first-process", "last-process":
				calls := 0
				process := ops.process
				h.state.ops.process = func(ctx context.Context, pid, uid, gid uint32) (nativeProcessIdentity, error) {
					calls++
					v, err := process(ctx, pid, uid, gid)
					if phase == "first-process" || calls == 2 {
						cancel()
					}
					return v, err
				}
			}
			h.state.operation.Lock()
			err := h.state.checkLocked(false, attempt)
			h.state.operation.Unlock()
			if err != ErrBinding || original.Err() != nil || h.state.ctx != original || held.closes != 0 {
				t.Fatal("late ready admitted or original lifetime/ownership lost")
			}
		})
	}
}
