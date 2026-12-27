// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"
)

const fdMeasurementRun = "-test.run=^TestNativeFDMeasurement$"
const fdMeasurementSelector = "aervium-native-fd-measurement-v1"
const fdMeasurementChildRun = "-test.run=^TestNativeFDMeasurementChild$"
const fdMeasurementChildSelector = "aervium-native-fd-child-v1"

func fdMeasurementRelease(release string, err error) bool {
	return err == nil && release == "15.1-RELEASE-p8"
}

func fdMeasurementUnjailed(read func() (uint32, error)) bool {
	if read == nil {
		return false
	}
	v, e := read()
	return e == nil && v == 0
}

// Jail-directory pseudo rows also arise from chroot. They are never a prison
// status oracle. Actual native callers fix both callbacks; host faults are
// synthetic. Every syscall/callback returns synchronously before any result.
func fdMeasurementGuardedTable(ctx context.Context, jailed func() (uint32, error), read func(context.Context) (fdTable, error)) (fdTable, string) {
	if !inheritedPacketContext(ctx) {
		return fdTable{}, "CHILD_BOUND"
	}
	if !fdMeasurementUnjailed(jailed) {
		return fdTable{}, "CHILD_JAIL_STATUS"
	}
	if !liveContext(ctx) {
		return fdTable{}, "CHILD_BOUND"
	}
	if read == nil {
		return fdTable{}, "CHILD_TABLE_CAPTURE"
	}
	v, e := read(ctx)
	if e != nil {
		return fdTable{}, "CHILD_TABLE_CAPTURE"
	}
	if !liveContext(ctx) {
		return fdTable{}, "CHILD_BOUND"
	}
	if !fdMeasurementUnjailed(jailed) {
		return fdTable{}, "CHILD_JAIL_STATUS"
	}
	if !liveContext(ctx) {
		return fdTable{}, "CHILD_BOUND"
	}
	return v, ""
}

func fdMeasurementRequested(args []string) bool {
	return len(args) == 5 && args[1] == fdMeasurementRun && args[2] == "-test.timeout=25s" && args[3] == "--" && args[4] == fdMeasurementSelector
}
func fdMeasurementChildRequested(args []string) string {
	if len(args) != 6 || args[1] != fdMeasurementChildRun || args[2] != "-test.timeout=4s" || args[3] != "--" || args[4] != fdMeasurementChildSelector {
		return ""
	}
	switch args[5] {
	case "plain", "adopt", "worker", "reject-pipe", "reject-kqueue":
		return args[5]
	}
	return ""
}

// This whitelist belongs ONLY to the exact measurement helper after forcing
// its own runtime poller initialization. It is NOT an installed tool profile.
// Returned FD integers provide no ownership/CLOEXEC/atomicity authority.
func fdMeasurementLayout(v fdTable, extra int32) bool {
	return fdMeasurementLayoutDiagnostic(v, extra) == ""
}

// Fixed failure classes preserve the same whitelist; no table row/count/value
// is formatted or used as authority. Empty is the only passing result.
func fdMeasurementLayoutDiagnostic(v fdTable, extra int32) string {
	if v.n < 8 || v.n > len(v.rows) || extra < -1 || extra >= 0 && extra < 3 {
		return "CHILD_LAYOUT_BOUNDS"
	}
	stdio, pseudo, kqueue, found := uint8(0), uint8(0), 0, extra == -1
	for _, r := range v.rows[:v.n] {
		switch {
		case r.fd < 0:
			if r.kind == 1 && r.fd == -4 {
				return "CHILD_LAYOUT_TRACE"
			}
			if r.kind == 1 && r.fd == -6 {
				return "CHILD_LAYOUT_TTY"
			}
			if r.kind != 1 || (r.fd != -1 && r.fd != -2 && r.fd != -3 && r.fd != -5) {
				return "CHILD_LAYOUT_PSEUDO"
			}
			bit := uint8(1 << uint(-r.fd-1))
			if pseudo&bit != 0 {
				return "CHILD_LAYOUT_PSEUDO"
			}
			pseudo |= bit
		case r.fd < 3:
			// FreeBSD anonymous pipe2 initializes BOTH endpoints with
			// FREAD|FWRITE; kinfo exports access bits 3, not POSIX stream
			// wiring as read-only/write-only. Only NONBLOCK may vary.
			const want = int32(3)
			bit := uint8(1 << uint(r.fd))
			if stdio&bit != 0 {
				return "CHILD_LAYOUT_STDIO_DUPLICATE"
			}
			if r.kind != 3 {
				return "CHILD_LAYOUT_STDIO_TYPE"
			}
			if r.flags&^0x20 != want {
				return "CHILD_LAYOUT_STDIO_ACCESS"
			}
			stdio |= bit
		case r.fd == extra:
			if found || r.kind != 2 {
				return "CHILD_LAYOUT_BRIDGE"
			}
			found = true
		case r.kind == 5:
			kqueue++
		default:
			return "CHILD_LAYOUT_UNEXPECTED"
		}
	}
	if stdio != 7 {
		return "CHILD_LAYOUT_STDIO_MISSING"
	}
	if pseudo != 23 { // cwd/root/chroot-jdir/text, guarded by actual unjailed reads.
		return "CHILD_LAYOUT_PSEUDO_MISSING"
	}
	if kqueue != 1 {
		return "CHILD_LAYOUT_KQUEUE_COUNT"
	}
	if !found {
		return "CHILD_LAYOUT_BRIDGE_MISSING"
	}
	return ""
}

// A negative control must isolate the deliberate owned extra descriptor: removing exactly
// that row must restore the positive layout. Other policy failures cannot pass.
func fdMeasurementExtraRejected(v fdTable, ownedFD, kind int32) bool {
	if ownedFD < 3 || kind != 3 && kind != 5 || v.n < 1 || v.n > len(v.rows) || fdMeasurementLayout(v, -1) {
		return false
	}
	found, matches := -1, 0
	for i, row := range v.rows[:v.n] {
		if row.fd == ownedFD {
			matches++
			if row.kind == kind {
				found = i
			}
		}
	}
	if matches != 1 || found < 0 {
		return false
	}
	copy(v.rows[found:], v.rows[found+1:v.n])
	v.n--
	v.rows[v.n] = fdTableEntry{}
	return fdMeasurementLayout(v, -1)
}
func TestFDMeasurementExactGates(t *testing.T) {
	good := []string{"binary", fdMeasurementRun, "-test.timeout=25s", "--", fdMeasurementSelector}
	if !fdMeasurementRequested(good) {
		t.Fatal("measurement exact gate")
	}
	for i := 1; i < len(good); i++ {
		b := slices.Clone(good)
		b[i] += "x"
		if fdMeasurementRequested(b) {
			t.Fatal("altered gate")
		}
	}
	for _, b := range [][]string{nil, good[:4], append(slices.Clone(good), "extra"), {"binary", "-test.run=.", "-test.timeout=25s", "--", fdMeasurementSelector}} {
		if fdMeasurementRequested(b) {
			t.Fatal("broad gate")
		}
	}
	for _, stage := range []string{"plain", "adopt", "worker", "reject-pipe", "reject-kqueue"} {
		g := []string{"binary", fdMeasurementChildRun, "-test.timeout=4s", "--", fdMeasurementChildSelector, stage}
		if fdMeasurementChildRequested(g) != stage {
			t.Fatal("child gate")
		}
		for i := 1; i < len(g); i++ {
			b := slices.Clone(g)
			b[i] += "x"
			if fdMeasurementChildRequested(b) != "" {
				t.Fatal("altered child gate")
			}
		}
	}
	if fdMeasurementChildRequested(nil) != "" {
		t.Fatal("empty child gate")
	}
}
func TestFDMeasurementLayoutRejectsLeaks(t *testing.T) {
	var b []byte
	for _, fd := range []int32{-5, -1, -2, -3} {
		b = append(b, fdTableVector(fd, 1, 1, "")...)
	}
	for fd := int32(0); fd < 3; fd++ {
		// Independently encoded FreeBSD FREAD|FWRITE|FNONBLOCK.
		b = append(b, fdTableVector(fd, 3, 0x23, "")...)
	}
	b = append(b, fdTableVector(3, 5, 3, "")...)
	v, e := parseFDTable(b)
	if e != nil || !fdMeasurementLayout(v, -1) {
		t.Fatal("independent plain layout")
	}
	with := v
	with.rows[with.n] = fdTableEntry{4, 2, 3}
	with.n++
	if !fdMeasurementLayout(with, 4) || fdMeasurementLayout(with, -1) || fdMeasurementLayout(v, 4) {
		t.Fatal("only exact recorded bridge")
	}
	for _, leak := range []fdTableEntry{{4, 3, 1}, {4, 5, 3}, {4, 1, 1}, {-4, 1, 3}, {-3, 1, 1}, {-6, 1, 3}} {
		bad := v
		bad.rows[bad.n] = leak
		bad.n++
		if fdMeasurementLayout(bad, -1) {
			t.Fatal("unaccounted descriptor or pseudo-vnode")
		}
	}
	for i := 0; i < v.n; i++ {
		bad := v
		bad.rows[i].kind = 255
		if fdMeasurementLayout(bad, -1) {
			t.Fatal("type confusion")
		}
	}
	bad := v
	bad.rows[4].flags = 2
	if fdMeasurementLayout(bad, -1) {
		t.Fatal("stdin access")
	}
	bad = v
	bad.n = 71
	if fdMeasurementLayout(bad, -1) {
		t.Fatal("count")
	}
	if fdMeasurementLayout(v, 0) || fdMeasurementLayout(v, -2) {
		t.Fatal("extra descriptor bound")
	}
	if fdMeasurementLayoutDiagnostic(v, -1) != "" {
		t.Fatal("positive diagnostic changed whitelist")
	}
	for row := 0; row < 4; row++ {
		bad := v
		copy(bad.rows[row:], bad.rows[row+1:bad.n])
		bad.n--
		bad.rows[bad.n] = fdTableEntry{}
		if fdMeasurementLayout(bad, -1) {
			t.Fatal("missing required chroot pseudo row admitted")
		}
	}
	// Every anonymous stdio endpoint must have BOTH FreeBSD access bits.
	// Stream wiring cannot excuse read-only/write-only/append/unknown modes.
	for row := 4; row < 7; row++ {
		for _, flags := range []int32{0x03, 0x23} {
			good := v
			good.rows[row].flags = flags
			if !fdMeasurementLayout(good, -1) {
				t.Fatal("duplex pipe access with optional nonblock rejected")
			}
		}
		for _, flags := range []int32{0, 1, 2, 0x21, 0x22, 0x07, 0x43, 0x103, 0x4003} {
			bad := v
			bad.rows[row].flags = flags
			if fdMeasurementLayout(bad, -1) || fdMeasurementLayoutDiagnostic(bad, -1) != "CHILD_LAYOUT_STDIO_ACCESS" {
				t.Fatal("wrong anonymous-pipe access or unknown flags admitted")
			}
		}
	}
	for _, tc := range []struct {
		change func(*fdTable)
		code   string
	}{
		{func(b *fdTable) { b.n = 71 }, "CHILD_LAYOUT_BOUNDS"},
		{func(b *fdTable) { b.rows[0].fd = -4 }, "CHILD_LAYOUT_TRACE"},
		{func(b *fdTable) { b.rows[0].fd = -6 }, "CHILD_LAYOUT_TTY"},
		{func(b *fdTable) { b.rows[4].flags = 2 }, "CHILD_LAYOUT_STDIO_ACCESS"},
		{func(b *fdTable) { b.rows[4].kind = 1 }, "CHILD_LAYOUT_STDIO_TYPE"},
		{func(b *fdTable) { b.rows[5].fd = 0 }, "CHILD_LAYOUT_STDIO_DUPLICATE"},
		{func(b *fdTable) { b.rows[b.n] = fdTableEntry{4, 3, 1}; b.n++ }, "CHILD_LAYOUT_UNEXPECTED"},
		{func(b *fdTable) { b.rows[b.n] = fdTableEntry{4, 5, 3}; b.n++ }, "CHILD_LAYOUT_KQUEUE_COUNT"},
	} {
		bad := v
		tc.change(&bad)
		if fdMeasurementLayout(bad, -1) || fdMeasurementLayoutDiagnostic(bad, -1) != tc.code {
			t.Fatal("diagnostic changed rejection or exposed table")
		}
	}
	// Move the known runtime kqueue so fd 3 can be the deliberate canary.
	v.rows[7].fd = 4
	for _, kind := range []int32{3, 5} {
		bad := v
		bad.rows[bad.n] = bad.rows[7]
		bad.rows[7] = fdTableEntry{3, kind, 1}
		bad.n++
		if !fdMeasurementExtraRejected(bad, 3, kind) || fdMeasurementExtraRejected(bad, 3, 2) {
			t.Fatal("negative control is not isolated")
		}
		bad.rows[4].kind = 1
		if fdMeasurementExtraRejected(bad, 3, kind) {
			t.Fatal("unrelated stdio fault cannot satisfy the extra-descriptor control")
		}
	}
}

func TestFDMeasurementReleaseGuard(t *testing.T) {
	for _, tc := range []struct {
		release string
		err     error
		pass    bool
	}{
		{"15.1-RELEASE-p8", nil, true},
		{"15.1-RELEASE-p8", errCleanup, false},
		{"15.1-RELEASE-p5", nil, false},
		{"15.1-RELEASE-p6", nil, false},
		{"15.1-RELEASE-p7", nil, false},
		{"15.1-RELEASE-p9", nil, false},
		{"15.1-RELEASE", nil, false},
		{"15.1-RELEASE-p08", nil, false},
		{"15.1-RELEASE-p8\n", nil, false},
		{"15.1-STABLE", nil, false},
		{"15.2-RELEASE-p8", nil, false},
		{"OpenBSD", nil, false},
		{"", nil, false},
	} {
		if got := fdMeasurementRelease(tc.release, tc.err); got != tc.pass {
			t.Errorf("release %q, syscall error %t: admitted %t, want %t", tc.release, tc.err != nil, got, tc.pass)
		}
	}
}

func TestFDMeasurementJailGuard(t *testing.T) {
	// Independent chroot helper layout: its -3 row is not prison authority.
	v := fdTable{n: 8}
	copy(v.rows[:], []fdTableEntry{{-5, 1, 1}, {-1, 1, 1}, {-2, 1, 1}, {-3, 1, 1}, {0, 3, 3}, {1, 3, 3}, {2, 3, 3}, {3, 5, 3}})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, tc := range []struct {
		status uint32
		err    error
		pass   bool
	}{{0, nil, true}, {1, nil, false}, {2, nil, false}, {0xffffffff, nil, false}, {0, errCleanup, false}} {
		statusCalls, tableCalls := 0, 0
		got, why := fdMeasurementGuardedTable(ctx, func() (uint32, error) {
			statusCalls++
			return tc.status, tc.err
		}, func(context.Context) (fdTable, error) { tableCalls++; return v, nil })
		if tc.pass {
			if why != "" || got != v || !fdMeasurementLayout(got, -1) || statusCalls != 2 || tableCalls != 1 {
				t.Fatal("positive unjailed chroot guards")
			}
		} else if why != "CHILD_JAIL_STATUS" || got != (fdTable{}) || statusCalls != 1 || tableCalls != 0 {
			t.Fatal("jail/error/unknown status reached table or returned metadata")
		}
	}
	statusCalls := 0
	got, why := fdMeasurementGuardedTable(ctx, func() (uint32, error) {
		statusCalls++
		if statusCalls == 2 {
			return 1, nil
		}
		return 0, nil
	}, func(context.Context) (fdTable, error) { return v, nil })
	if why != "CHILD_JAIL_STATUS" || got != (fdTable{}) || statusCalls != 2 {
		t.Fatal("changed actual status retained a table")
	}
	if got, why := fdMeasurementGuardedTable(ctx, nil, nil); got != (fdTable{}) || why != "CHILD_JAIL_STATUS" {
		t.Fatal("missing status authority")
	}
	if fdMeasurementUnjailed(nil) {
		t.Fatal("nil status reader admitted")
	}
	if got, why := fdMeasurementGuardedTable(ctx, func() (uint32, error) { return 0, nil }, nil); got != (fdTable{}) || why != "CHILD_TABLE_CAPTURE" {
		t.Fatal("nil capture admitted")
	}
	if got, why := fdMeasurementGuardedTable(ctx, func() (uint32, error) { return 0, nil }, func(context.Context) (fdTable, error) { return v, errCleanup }); got != (fdTable{}) || why != "CHILD_TABLE_CAPTURE" {
		t.Fatal("partial capture retained")
	}
	dead, stop := context.WithCancel(ctx)
	stop()
	for _, bad := range []context.Context{nil, context.Background(), dead} {
		calls := 0
		got, why := fdMeasurementGuardedTable(bad, func() (uint32, error) { calls++; return 0, nil }, func(context.Context) (fdTable, error) { calls++; return v, nil })
		if got != (fdTable{}) || why != "CHILD_BOUND" || calls != 0 {
			t.Fatal("invalid/unbounded/canceled context reached native callbacks")
		}
	}
}

func TestFDMeasurementJailGuardPendingCancel(t *testing.T) {
	for _, stage := range []string{"initial-status", "table", "final-status"} {
		t.Run(stage, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			entered, release, joined := make(chan struct{}), make(chan struct{}), make(chan struct{})
			var once sync.Once
			t.Cleanup(func() { cancel(); once.Do(func() { close(release) }); <-joined })
			pause := func() { close(entered); <-release }
			statusCalls, tableCalls := 0, 0
			readStatus := func() (uint32, error) {
				statusCalls++
				if stage == "initial-status" && statusCalls == 1 || stage == "final-status" && statusCalls == 2 {
					pause()
				}
				return 0, nil
			}
			type result struct {
				table fdTable
				why   string
			}
			returned := make(chan result, 1)
			go func() {
				defer close(joined)
				v, why := fdMeasurementGuardedTable(ctx, readStatus, func(context.Context) (fdTable, error) {
					tableCalls++
					if stage == "table" {
						pause()
					}
					return fdTable{n: 1}, nil
				})
				returned <- result{v, why}
			}()
			select {
			case <-entered:
			case <-ctx.Done():
				t.Fatal("callback did not enter")
			}
			cancel()
			select {
			case <-returned:
				t.Fatal("pending actual callback returned early")
			default:
			}
			once.Do(func() { close(release) })
			got := <-returned
			if got.table != (fdTable{}) || got.why != "CHILD_BOUND" {
				t.Fatal("late zero/nil callback revived canceled table")
			}
			if stage == "initial-status" && tableCalls != 0 || stage == "table" && statusCalls != 1 || stage == "final-status" && (statusCalls != 2 || tableCalls != 1) {
				t.Fatal("canceled guard entered later callback or retried")
			}
		})
	}
}

func TestFDMeasurementOwnedNegativeCanary(t *testing.T) {
	// Runtime kqueue remains fd3; the child-owned queue deliberately uses fd7.
	// The held syscall result, never a snapshot lookup, selects the canary.
	v := fdTable{n: 9}
	copy(v.rows[:], []fdTableEntry{{-5, 1, 1}, {-1, 1, 1}, {-2, 1, 1}, {-3, 1, 1}, {0, 3, 3}, {1, 3, 3}, {2, 3, 3}, {3, 5, 3}, {7, 5, 3}})
	if !fdMeasurementExtraRejected(v, 7, 5) || fdMeasurementLayout(v, -1) {
		t.Fatal("owned child queue did not isolate the negative control")
	}
	for _, fd := range []int32{-1, 0, 1, 2, 4, 6, 2147483647} {
		if fdMeasurementExtraRejected(v, fd, 5) {
			t.Fatal("missing/unowned/stdio canary accepted")
		}
	}
	for _, kind := range []int32{0, 1, 2, 3, 4, 6} {
		if fdMeasurementExtraRejected(v, 7, kind) {
			t.Fatal("wrong owned kernel type accepted")
		}
	}
	for _, mutate := range []func(*fdTable){
		func(b *fdTable) { b.rows[b.n] = b.rows[8]; b.n++ },
		func(b *fdTable) { b.rows[7].fd = 7 },
		func(b *fdTable) { b.rows[8].kind = 3 },
		func(b *fdTable) { b.rows[b.n] = fdTableEntry{9, 3, 3}; b.n++ },
		func(b *fdTable) { b.rows[b.n] = fdTableEntry{9, 5, 3}; b.n++ },
		func(b *fdTable) { b.rows[0].fd = -4 },
		func(b *fdTable) { b.rows[0].fd = -6 },
		func(b *fdTable) { b.rows[1] = b.rows[0] },
		func(b *fdTable) { b.rows[4].flags = 1 },
		func(b *fdTable) { b.rows[5].kind = 1 },
		func(b *fdTable) { b.n = 71 },
	} {
		bad := v
		mutate(&bad)
		if fdMeasurementExtraRejected(bad, 7, 5) {
			t.Fatal("unrelated/duplicate/missing positive layout fault satisfied negative control")
		}
	}
	// Independent inherited pipe control still requires exactly fd3, with the
	// initialized runtime queue elsewhere. This is not kqueue inheritance proof.
	pipe := v
	pipe.rows[7] = fdTableEntry{3, 3, 3}
	pipe.rows[8] = fdTableEntry{7, 5, 3}
	if !fdMeasurementExtraRejected(pipe, 3, 3) || fdMeasurementExtraRejected(pipe, 7, 3) {
		t.Fatal("separate inherited pipe negative control changed")
	}
}
