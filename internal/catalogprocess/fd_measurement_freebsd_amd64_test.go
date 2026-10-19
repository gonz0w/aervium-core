// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package catalogprocess

import (
	"context"
	"io"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/localidentity"
)

const fdProbeRejected = "fd-probe-rejected\nPASS\n"

const fdMeasurementOutput = "{\"cases\":[\"SELF_TABLE\",\"STDIO_EXEC\",\"FD3_ADOPT\",\"WORKER_NO_LEAK\",\"CONCURRENT_EXEC\",\"EXTRA_REJECT\"],\"kind\":\"fd_exec_primitives\",\"version\":1}\nPASS\n"

// Exact candidate/plan review must precede any guest execution. These are root
// self-test helpers, NOT installed tools, ordinary accounts, a frozen-worker
// replacement, complete entry tracing or native collection admission.
func TestNativeFDMeasurement(t *testing.T) {
	if !fdMeasurementRequested(os.Args) {
		t.Skip("separately reviewed exact manual FD measurement only")
	}
	if !fdMeasurementRoot() {
		t.Fatal("measurement entry")
	}
	for _, c := range []struct {
		name string
		run  func(*testing.T)
	}{
		{"SELF_TABLE", measureFDSelf}, {"STDIO_EXEC", measureFDStdio}, {"FD3_ADOPT", measureFDAdopt},
		{"WORKER_NO_LEAK", measureFDWorker}, {"CONCURRENT_EXEC", measureFDConcurrent}, {"EXTRA_REJECT", measureFDReject},
	} {
		if !t.Run(c.name, func(t *testing.T) {
			t.Cleanup(func() {
				nativePacketRoots.Lock()
				a := len(nativePacketRoots.held)
				nativePacketRoots.Unlock()
				inheritedPacketRoots.Lock()
				b := len(inheritedPacketRoots.held)
				inheritedPacketRoots.Unlock()
				packetRoots.Lock()
				c := len(packetRoots.held)
				packetRoots.Unlock()
				if a != 0 || b != 0 || c != 0 {
					t.Error("measurement case custody retained")
				}
			})
			c.run(t)
		}) {
			return
		}
	}
	_, _ = os.Stdout.WriteString(fdMeasurementOutput[:len(fdMeasurementOutput)-5]) // testing adds PASS\n.
}
func fdMeasurementRoot() bool {
	if !packetMeasurementEnvironment(os.Environ()) {
		return false
	}
	if wd, e := os.Getwd(); e != nil || wd != "/" {
		return false
	}
	if release, e := syscall.Sysctl("kern.osrelease"); e != nil || release != "15.1-RELEASE-p5" {
		return false
	}
	if !fdMeasurementUnjailed(fdMeasurementJailStatus) {
		return false
	}
	c, e := localidentity.CaptureCredentials()
	return e == nil && installedRootProfile(c)
}
func fdMeasurementChildArgs(stage string) []string {
	return []string{fdMeasurementChildRun, "-test.timeout=4s", "--", fdMeasurementChildSelector, stage}
}
func fdMeasurementJailStatus() (uint32, error) {
	// Fixed read-only calling-credential status, not a pseudo vnode or PID.
	// Go's bounded four-byte result rejects errors and non-four-byte replies.
	return syscall.SysctlUint32("security.jail.jailed")
}
func fdMeasurementReadTable(ctx context.Context) (fdTable, string) {
	return fdMeasurementGuardedTable(ctx, fdMeasurementJailStatus, captureNativeFDTable)
}
func fdMeasurementSnapshotDiagnostic(ctx context.Context, extra int32) string {
	v, why := fdMeasurementReadTable(ctx)
	if why != "" {
		return why
	}
	if reason := fdMeasurementLayoutDiagnostic(v, extra); reason != "" {
		return reason
	}
	// Read-only diagnostic flag readback. Unlike owned RawConn/Files below,
	// a detached kqueue FD number is not retained authority or an atomic proof.
	for _, r := range v.rows[:v.n] {
		if r.fd < 0 {
			continue
		}
		flags, e := measureFDFlags(int(r.fd), syscall.F_GETFD)
		if e != nil {
			return "CHILD_FLAG_READBACK"
		}
		if r.fd < 3 && flags&syscall.FD_CLOEXEC != 0 || r.fd >= 3 && flags&syscall.FD_CLOEXEC == 0 {
			return "CHILD_CLOEXEC"
		}
	}
	w, why := fdMeasurementReadTable(ctx)
	if why != "" {
		if why == "CHILD_TABLE_CAPTURE" {
			return "CHILD_TABLE_RECAPTURE"
		}
		return why
	}
	if w != v {
		return "CHILD_TABLE_CHANGED"
	}
	if !liveContext(ctx) {
		return "CHILD_BOUND"
	}
	return ""
}
func fdMeasurementInitializePoller() bool {
	r, w, e := os.Pipe()
	if e != nil {
		return false
	}
	// os.Pipe's pollable registration initializes this binary's runtime kqueue;
	// explicit deadline support must be real. No runtime FD is passed to exec.
	ok := r.SetReadDeadline(time.Now().Add(time.Second)) == nil
	if r.Close() != nil {
		ok = false
	}
	if w.Close() != nil {
		ok = false
	}
	return ok
}
func TestNativeFDMeasurementChild(t *testing.T) {
	stage := fdMeasurementChildRequested(os.Args)
	if stage == "" {
		t.Skip("exact private FD child selector only")
	}
	if !fdMeasurementRoot() {
		t.Fatal("measurement child entry")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3500*time.Millisecond)
	defer cancel()
	var inherited *inheritedPacket
	var endpoint *packetEndpoint
	extra := int32(-1)
	if stage == "adopt" || stage == "worker" {
		// Exec deliberately clears CLOEXEC only for the selected fd 3. Mark it
		// through the actual production adoption path before any child Start.
		flags, e := measureFDFlags(3, syscall.F_GETFD)
		if e != nil || flags&syscall.FD_CLOEXEC != 0 {
			t.Fatal("initial selected original")
		}
		inherited, e = adoptNativeInheritedPacket(ctx)
		if inherited != nil {
			t.Cleanup(func() {
				if inherited.close() != nil {
					t.Error("child original/duplicate/watch join")
				}
			})
		}
		if e != nil || inherited == nil {
			t.Fatal("actual original adoption")
		}
		parent := os.Getppid()
		if parent <= 1 || parent > 2147483647 {
			t.Fatal("kernel parent")
		}
		endpoint, e = inherited.bind(bridgeIdentity{pid: uint32(parent), groups: []uint32{0}})
		if e != nil || endpoint == nil {
			t.Fatal("actual inherited duplicate")
		}
		n, ok := inherited.state.handle.(*nativeInheritedPacket)
		if !ok || !n.closed || n.conn == nil {
			t.Fatal("recorded original close")
		}
		raw, e := n.conn.SyscallConn()
		if e != nil {
			t.Fatal("retained connection")
		}
		if raw.Control(func(fd uintptr) {
			if fd <= 2147483647 {
				extra = int32(fd)
			}
		}) != nil || extra < 4 {
			t.Fatal("actual duplicate descriptor")
		}
		if _, e := measureFDFlags(3, syscall.F_GETFD); e != syscall.EBADF {
			t.Fatal("original closure before further opens")
		}
	}
	if !fdMeasurementInitializePoller() {
		t.Fatal("runtime poller initialization")
	}
	for _, fd := range []int{0, 1, 2} {
		var st syscall.Stat_t
		if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFIFO {
			t.Fatal("explicit standard pipes")
		}
		// Independent native access-mode oracle; kinfo's translated flags
		// and the actual standard stream protocol are separate observations.
		flags, e := measureFDFlags(fd, syscall.F_GETFL)
		if e != nil || flags&syscall.O_ACCMODE != syscall.O_RDWR {
			t.Fatal("explicit standard pipe access")
		}
	}
	b, e := io.ReadAll(io.LimitReader(os.Stdin, 32))
	if e != nil || string(b) != fdProbeInput {
		t.Fatal("standard input and actual EOF")
	}
	if stage == "reject-pipe" || stage == "reject-kqueue" {
		// Pipe inheritance is a separate control. A default FreeBSD kqueue is not
		// fork-inherited: create that deliberate canary only inside this exact child.
		// Its actual held handle supplies ownership; a snapshot never selects a fd.
		ownedFD, kind := int32(3), int32(3)
		if stage == "reject-kqueue" {
			fd, e := syscall.Kqueue()
			if e != nil {
				t.Fatal("negative known kqueue")
			}
			f := os.NewFile(uintptr(fd), "measurement-known-kqueue")
			if f == nil {
				_ = syscall.Close(fd)
				t.Fatal("negative kqueue handle")
			}
			t.Cleanup(func() {
				if f.Close() != nil {
					t.Error("negative kqueue cleanup")
				}
			})
			if fd < 3 || uint64(fd) > 2147483647 {
				t.Fatal("negative kqueue descriptor bound")
			}
			if packetMarkFD(fd) != nil {
				t.Fatal("negative kqueue CLOEXEC")
			}
			var st syscall.Stat_t
			flags, e := measureFDFlags(fd, syscall.F_GETFL)
			if syscall.Fstat(fd, &st) != nil || e != nil || flags&syscall.O_ACCMODE != syscall.O_RDWR {
				t.Fatal("negative kqueue readback")
			}
			ownedFD, kind = int32(fd), 5
		}
		v, why := fdMeasurementReadTable(ctx)
		if why != "" {
			t.Fatal(why)
		}
		if !fdMeasurementExtraRejected(v, ownedFD, kind) {
			t.Fatal("deliberate extra descriptor accepted")
		}
		// Re-observe the actual table while the known canary remains held. Neither
		// equality nor this read-only table grants ownership/atomic-history proof.
		w, why := fdMeasurementReadTable(ctx)
		if why != "" {
			t.Fatal(why)
		}
		if w != v {
			t.Fatal("CHILD_TABLE_CHANGED")
		}
		if !liveContext(ctx) {
			t.Fatal("CHILD_BOUND")
		}
		if n, e := os.Stdout.WriteString("fd-probe-rejected\n"); e != nil || n != 18 {
			t.Fatal("bounded rejection output")
		}
		return
	}
	if reason := fdMeasurementSnapshotDiagnostic(ctx, extra); reason != "" {
		t.Fatal(reason)
	}
	if stage == "adopt" || stage == "worker" {
		b, e := endpoint.receive(ctx)
		if e != nil || string(b) != fdProbeInput {
			t.Fatal("actual kernel parent packet")
		}
		b, e = endpoint.receive(ctx)
		if e != io.EOF || len(b) != 0 {
			t.Fatal("actual parent half-close EOF")
		}
		// Hold the actual production duplicate/source route while a worker-like
		// child execs with explicit stdio and NO ExtraFiles or credential override.
		if stage == "worker" {
			if e := runFDMeasurementChild(ctx, fdMeasurementChildArgs("plain"), nil, nil, fdProbeOutput); e != nil {
				t.Fatal("worker-like exec inheritance")
			}
		}
		if inherited.guard("measurement-after-worker") != nil {
			t.Fatal("held duplicate after worker join")
		}
		if reason := fdMeasurementSnapshotDiagnostic(ctx, extra); reason != "" {
			t.Fatal(reason)
		}
		if endpoint.send(ctx, []byte(fdProbeInput)) != nil || endpoint.shutdown(ctx) != nil || inherited.close() != nil {
			t.Fatal("real packet and child custody join")
		}
	}
	if n, e := os.Stdout.WriteString("fd-probe-ok\n"); e != nil || n != 12 {
		t.Fatal("bounded child output")
	}
}
func measureFDSelf(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r, w, e := os.Pipe()
	if e != nil {
		t.Fatal("known pipe acquisition")
	}
	closed := false
	t.Cleanup(func() {
		if !closed {
			closed = true
			re, we := r.Close(), w.Close()
			if re != nil || we != nil {
				t.Error("known pipe cleanup")
			}
		}
	})
	v, why := fdMeasurementReadTable(ctx)
	if why != "" {
		t.Fatal("bounded kernel descriptor ABI", why)
	}
	for _, f := range []*os.File{r, w} {
		found := false
		for _, row := range v.rows[:v.n] {
			if row.fd == int32(f.Fd()) && row.kind == 3 && row.flags&^0x20 == 3 {
				found = true
			}
		}
		var st syscall.Stat_t
		if !found || syscall.Fstat(int(f.Fd()), &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFIFO {
			t.Fatal("independent known pipe/ABI")
		}
		flags, e := measureFDFlags(int(f.Fd()), syscall.F_GETFD)
		if e != nil || flags&syscall.FD_CLOEXEC == 0 {
			t.Fatal("known pipe CLOEXEC")
		}
		access, e := measureFDFlags(int(f.Fd()), syscall.F_GETFL)
		if e != nil || access&syscall.O_ACCMODE != syscall.O_RDWR {
			t.Fatal("independent known pipe access")
		}
	}
	closed = true
	re, we := r.Close(), w.Close()
	if re != nil || we != nil {
		t.Fatal("actual known pipe close")
	}
	if _, why := fdMeasurementReadTable(ctx); why != "" {
		t.Fatal("post-close bounded observation", why)
	}
}
func measureFDStdio(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if e := runFDMeasurementChild(ctx, fdMeasurementChildArgs("plain"), nil, nil, fdProbeOutput); e != nil {
		t.Fatal("stdio actual exec/EOF/Wait/watch", e)
	}
}
func measureFDBridge(t *testing.T, stage string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p, e := acquireNativePacketPair(ctx)
	if p != nil {
		t.Cleanup(func() {
			if p.close() != nil {
				t.Error("parent packet custody join")
			}
		})
	}
	if e != nil || p == nil {
		t.Fatal("parent pair")
	}
	e = runFDMeasurementChild(ctx, fdMeasurementChildArgs(stage), []*os.File{p.original[1]}, func(child *os.Process) error {
		if p.closeOriginal(1) != nil {
			return errCleanup
		}
		if child.Pid < 1 || child.Pid > 2147483647 {
			return errCleanup
		}
		endpoint, e := p.wrap(0, bridgeIdentity{pid: uint32(child.Pid), groups: []uint32{0}})
		if e != nil || endpoint == nil || p.closeOriginal(0) != nil {
			return errCleanup
		}
		if endpoint.send(ctx, []byte(fdProbeInput)) != nil || endpoint.shutdown(ctx) != nil {
			return errCleanup
		}
		b, e := endpoint.receive(ctx)
		if e != nil || string(b) != fdProbeInput {
			return errCleanup
		}
		b, e = endpoint.receive(ctx)
		if e != io.EOF || len(b) != 0 {
			return errCleanup
		}
		return nil
	}, fdProbeOutput)
	if e != nil || p.close() != nil {
		t.Fatal("fd3 actual Start/adopt/duplicate/packet/worker/Wait/close joins", e)
	}
}
func measureFDAdopt(t *testing.T)  { measureFDBridge(t, "adopt") }
func measureFDWorker(t *testing.T) { measureFDBridge(t, "worker") }
func measureFDConcurrent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p, e := acquireNativePacketPair(ctx)
	if p != nil {
		t.Cleanup(func() {
			if p.close() != nil {
				t.Error("concurrent pair cleanup")
			}
		})
	}
	if e != nil || p == nil {
		t.Fatal("concurrent parent pair")
	}
	// A real held source canary too: the externally pinned self test binary,
	// never an account/key/database file. This open does not set its authority.
	path, e := os.Executable()
	if e != nil {
		t.Fatal("known self source")
	}
	source, e := os.Open(path) // #nosec G304 -- actual kernel self executable in this exact manually gated test; independently pinned by the host, read-only CLOEXEC canary, no caller path or installed-source authority.
	if e != nil {
		t.Fatal("known source canary")
	}
	t.Cleanup(func() {
		if source.Close() != nil {
			t.Error("known source canary close")
		}
	})
	raw, e := source.SyscallConn()
	good := false
	if e != nil || raw.Control(func(fd uintptr) {
		if fd <= 2147483647 {
			flags, e := measureFDFlags(int(fd), syscall.F_GETFD)
			good = e == nil && flags&syscall.FD_CLOEXEC != 0
		}
	}) != nil || !good {
		t.Fatal("known held source CLOEXEC")
	}
	// Both original and FileConn duplicate forms stay held during all execs.
	for i := 0; i < 2; i++ {
		if _, e := p.wrap(i, bridgeIdentity{pid: uint32(os.Getpid()), groups: []uint32{0}}); e != nil {
			t.Fatal("concurrent duplicate")
		}
	}
	var wg sync.WaitGroup
	errors := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errors <- runFDMeasurementChild(ctx, fdMeasurementChildArgs("plain"), nil, nil, fdProbeOutput)
		}()
	}
	wg.Wait()
	close(errors)
	for e := range errors {
		if e != nil {
			t.Fatal("concurrent actual exec/no extra inheritance", e)
		}
	}
	if p.close() != nil {
		t.Fatal("concurrent final pair join")
	}
}
func measureFDReject(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r, w, e := os.Pipe()
	if e != nil {
		t.Fatal("negative known pipe")
	}
	t.Cleanup(func() {
		re, we := r.Close(), w.Close()
		if re != nil || we != nil {
			t.Error("negative pipe cleanup")
		}
	})
	if e := runFDMeasurementChild(ctx, fdMeasurementChildArgs("reject-pipe"), []*os.File{r}, nil, fdProbeRejected); e != nil {
		t.Fatal("actual extra pipe rejection", e)
	}
	if e := runFDMeasurementChild(ctx, fdMeasurementChildArgs("reject-kqueue"), nil, nil, fdProbeRejected); e != nil {
		t.Fatal("extra kqueue is not excused as runtime", e)
	}
}
func TestFDTableNativeInvalidContext(t *testing.T) {
	for _, ctx := range []context.Context{nil, context.Background()} {
		if v, e := captureNativeFDTable(ctx); e == nil || v != (fdTable{}) {
			t.Fatal("native invalid context acquired")
		}
	}
}
