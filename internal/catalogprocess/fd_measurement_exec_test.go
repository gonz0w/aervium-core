// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const fdProbeInput = "fd-probe\n"
const fdProbeOutput = "fd-probe-ok\nPASS\n"

// Only fixed failure codes leave the bounded child stdout capture. This is
// diagnostic evidence after failure, never output acceptance or custody proof.
// Unknown/truncated/multiple/private output has one non-descriptive code.
var fdChildFailure = regexp.MustCompile(`^--- FAIL: TestNativeFDMeasurementChild \([0-9]{1,3}\.[0-9]{2}s\)\n    fd_measurement_freebsd_amd64_test\.go:[1-9][0-9]{0,5}: ([^\r\n]+)\nFAIL\n$`)

func fdMeasurementChildDiagnostic(raw []byte) string {
	if len(raw) == 0 || len(raw) > 256 {
		return "CHILD_UNCLASSIFIED"
	}
	m := fdChildFailure.FindSubmatch(raw)
	if len(m) != 2 {
		return "CHILD_UNCLASSIFIED"
	}
	// Exact literals from this reviewed self-test helper only. No raw stdout,
	// spawn error, descriptor, PID, path or credential becomes an error message.
	switch string(m[1]) {
	case "CHILD_LAYOUT_BOUNDS", "CHILD_LAYOUT_PSEUDO", "CHILD_LAYOUT_STDIO", "CHILD_LAYOUT_BRIDGE",
		"CHILD_LAYOUT_TRACE", "CHILD_LAYOUT_TTY", "CHILD_LAYOUT_STDIO_DUPLICATE", "CHILD_LAYOUT_STDIO_TYPE", "CHILD_LAYOUT_STDIO_ACCESS",
		"CHILD_LAYOUT_UNEXPECTED", "CHILD_LAYOUT_STDIO_MISSING", "CHILD_LAYOUT_PSEUDO_MISSING",
		"CHILD_LAYOUT_KQUEUE_COUNT", "CHILD_LAYOUT_BRIDGE_MISSING", "CHILD_TABLE_CAPTURE",
		"CHILD_FLAG_READBACK", "CHILD_CLOEXEC", "CHILD_TABLE_RECAPTURE", "CHILD_TABLE_CHANGED", "CHILD_BOUND", "CHILD_JAIL_STATUS":
		return string(m[1]) // Exact closed-set constant only; no arbitrary text.
	case "measurement child entry":
		return "CHILD_ENTRY"
	case "initial selected original", "actual original adoption", "recorded original close", "original closure before further opens":
		return "CHILD_ORIGINAL"
	case "kernel parent", "actual inherited duplicate", "retained connection", "actual duplicate descriptor":
		return "CHILD_DUPLICATE"
	case "runtime poller initialization":
		return "CHILD_POLLER"
	case "explicit standard pipes":
		return "CHILD_STDIO"
	case "explicit standard pipe access":
		return "CHILD_STDIO_ACCESS"
	case "standard input and actual EOF":
		return "CHILD_INPUT"
	case "complete child descriptor policy/readback":
		return "CHILD_LAYOUT"
	case "deliberate extra descriptor accepted":
		return "CHILD_NEGATIVE_CONTROL"
	case "actual kernel parent packet", "actual parent half-close EOF":
		return "CHILD_PACKET"
	case "worker-like exec inheritance":
		return "CHILD_WORKER"
	case "held duplicate after worker join", "real packet and child custody join":
		return "CHILD_JOIN"
	case "negative known kqueue":
		return "CHILD_KQUEUE_CREATE"
	case "negative kqueue handle":
		return "CHILD_KQUEUE_HANDLE"
	case "negative kqueue descriptor bound":
		return "CHILD_KQUEUE_BOUND"
	case "negative kqueue CLOEXEC":
		return "CHILD_KQUEUE_CLOEXEC"
	case "negative kqueue readback":
		return "CHILD_KQUEUE_READBACK"
	case "negative kqueue cleanup":
		return "CHILD_KQUEUE_CLOSE"
	case "bounded rejection output", "bounded child output":
		return "CHILD_OUTPUT"
	default:
		return "CHILD_UNCLASSIFIED"
	}
}

type fdMeasurementChildError struct{ code string }

func (e fdMeasurementChildError) Error() string { return "measurement child rejected: " + e.code }
func (e fdMeasurementChildError) Unwrap() error { return errCleanup }

func TestFDMeasurementChildDiagnostics(t *testing.T) {
	prefix := "--- FAIL: TestNativeFDMeasurementChild (0.01s)\n    fd_measurement_freebsd_amd64_test.go:198: "
	suffix := "\nFAIL\n"
	for _, tc := range []struct{ reason, code string }{
		{"complete child descriptor policy/readback", "CHILD_LAYOUT"},
		{"CHILD_LAYOUT_STDIO", "CHILD_LAYOUT_STDIO"},
		{"CHILD_CLOEXEC", "CHILD_CLOEXEC"},
		{"CHILD_TABLE_CHANGED", "CHILD_TABLE_CHANGED"},
		{"CHILD_JAIL_STATUS", "CHILD_JAIL_STATUS"},
		{"CHILD_LAYOUT_TRACE", "CHILD_LAYOUT_TRACE"},
		{"CHILD_LAYOUT_TTY", "CHILD_LAYOUT_TTY"},
		{"CHILD_LAYOUT_STDIO_ACCESS", "CHILD_LAYOUT_STDIO_ACCESS"},
		{"CHILD_LAYOUT_STDIO_TYPE", "CHILD_LAYOUT_STDIO_TYPE"},
		{"CHILD_LAYOUT_STDIO_DUPLICATE", "CHILD_LAYOUT_STDIO_DUPLICATE"},
		{"measurement child entry", "CHILD_ENTRY"},
		{"runtime poller initialization", "CHILD_POLLER"},
		{"explicit standard pipes", "CHILD_STDIO"},
		{"explicit standard pipe access", "CHILD_STDIO_ACCESS"},
		{"standard input and actual EOF", "CHILD_INPUT"},
	} {
		if got := fdMeasurementChildDiagnostic([]byte(prefix + tc.reason + suffix)); got != tc.code {
			t.Fatal("fixed diagnostic classification")
		}
	}
	good := prefix + "complete child descriptor policy/readback" + suffix
	for _, raw := range []string{
		"", "PASS\n", good[:len(good)-1], good + good,
		strings.ReplaceAll(good, "TestNativeFDMeasurementChild", "ForeignChild"),
		strings.ReplaceAll(good, ".go:198:", ".go:0:"),
		strings.ReplaceAll(good, "0.01s", "private-canary"),
		prefix + "complete child descriptor policy/readback private-canary" + suffix,
		prefix + "private-canary FD/PID/path/credential" + suffix,
		strings.Repeat("x", 257),
	} {
		e := fdMeasurementChildError{fdMeasurementChildDiagnostic([]byte(raw))}
		if e.Error() != "measurement child rejected: CHILD_UNCLASSIFIED" || !errors.Is(e, errCleanup) {
			t.Fatal("unknown/private/truncated output disclosed or accepted")
		}
	}
}

// Closed measurement-only parent operations. No raw operation error is retained.
type fdMeasurementExecStage uint8

const (
	fdExecNone fdMeasurementExecStage = iota
	fdExecPipe
	fdExecDeadline
	fdExecStart
	fdExecStartBadFD
	fdExecInput
	fdExecCallback
	fdExecWait
	fdExecState
	fdExecStdoutRead
	fdExecStdoutBound
	fdExecStdoutMismatch
	fdExecStderrRead
	fdExecStderrPresent
	fdExecContext
	fdExecCloseChildInput
	fdExecCloseParentInput
	fdExecCloseParentOutput
	fdExecCloseChildOutput
	fdExecCloseParentError
	fdExecCloseChildError
	fdExecKill
	fdExecFailedStartWait
)

func (s fdMeasurementExecStage) code() string {
	switch s {
	case fdExecPipe:
		return "PARENT_PIPE"
	case fdExecDeadline:
		return "PARENT_DEADLINE"
	case fdExecStart:
		return "PARENT_START"
	case fdExecStartBadFD:
		return "PARENT_START_EBADF"
	case fdExecInput:
		return "PARENT_INPUT"
	case fdExecCallback:
		return "PARENT_CALLBACK"
	case fdExecWait:
		return "PARENT_WAIT"
	case fdExecState:
		return "PARENT_STATE"
	case fdExecStdoutRead:
		return "PARENT_STDOUT_READ"
	case fdExecStdoutBound:
		return "PARENT_STDOUT_BOUND"
	case fdExecStdoutMismatch:
		return "PARENT_STDOUT_MISMATCH"
	case fdExecStderrRead:
		return "PARENT_STDERR_READ"
	case fdExecStderrPresent:
		return "PARENT_STDERR_PRESENT"
	case fdExecContext:
		return "PARENT_CONTEXT"
	case fdExecCloseChildInput:
		return "CLOSE_CHILD_INPUT"
	case fdExecCloseParentInput:
		return "CLOSE_PARENT_INPUT"
	case fdExecCloseParentOutput:
		return "CLOSE_PARENT_OUTPUT"
	case fdExecCloseChildOutput:
		return "CLOSE_CHILD_OUTPUT"
	case fdExecCloseParentError:
		return "CLOSE_PARENT_ERROR"
	case fdExecCloseChildError:
		return "CLOSE_CHILD_ERROR"
	case fdExecKill:
		return "CLEANUP_KILL"
	case fdExecFailedStartWait:
		return "CLEANUP_FAILED_START_WAIT"
	default:
		return "PARENT_UNCLASSIFIED"
	}
}

// Keep the first observed failure, all later fixed operation classes and any
// closed child code. Secondary cleanup cannot overwrite the primary diagnosis.
// These are failure diagnostics only, never cleanup/custody acceptance evidence.
type fdMeasurementExecFailure struct {
	first    fdMeasurementExecStage
	observed uint32
	child    string
}

func (e *fdMeasurementExecFailure) record(s fdMeasurementExecStage) {
	if s <= fdExecNone || s > fdExecFailedStartWait {
		s = fdExecStart
	}
	if e.first == fdExecNone {
		e.first = s
	}
	e.observed |= 1 << s
}
func (e fdMeasurementExecFailure) Error() string {
	result := "measurement exec failed: " + e.first.code()
	for s := fdExecPipe; s <= fdExecFailedStartWait; s++ {
		if s != e.first && e.observed&(1<<s) != 0 {
			result += "; " + s.code()
		}
	}
	if e.child != "" {
		result += "; " + fdMeasurementClosedChildCode(e.child)
	}
	return result
}
func fdMeasurementClosedChildCode(code string) string {
	switch code {
	case "CHILD_LAYOUT_BOUNDS", "CHILD_LAYOUT_PSEUDO", "CHILD_LAYOUT_STDIO", "CHILD_LAYOUT_BRIDGE",
		"CHILD_LAYOUT_TRACE", "CHILD_LAYOUT_TTY", "CHILD_LAYOUT_STDIO_DUPLICATE", "CHILD_LAYOUT_STDIO_TYPE", "CHILD_LAYOUT_STDIO_ACCESS",
		"CHILD_LAYOUT_UNEXPECTED", "CHILD_LAYOUT_STDIO_MISSING", "CHILD_LAYOUT_PSEUDO_MISSING", "CHILD_LAYOUT_KQUEUE_COUNT", "CHILD_LAYOUT_BRIDGE_MISSING",
		"CHILD_TABLE_CAPTURE", "CHILD_FLAG_READBACK", "CHILD_CLOEXEC", "CHILD_TABLE_RECAPTURE", "CHILD_TABLE_CHANGED", "CHILD_BOUND", "CHILD_JAIL_STATUS",
		"CHILD_ENTRY", "CHILD_ORIGINAL", "CHILD_DUPLICATE", "CHILD_POLLER", "CHILD_STDIO", "CHILD_STDIO_ACCESS", "CHILD_INPUT", "CHILD_LAYOUT",
		"CHILD_KQUEUE_CREATE", "CHILD_KQUEUE_HANDLE", "CHILD_KQUEUE_BOUND", "CHILD_KQUEUE_CLOEXEC", "CHILD_KQUEUE_READBACK", "CHILD_KQUEUE_CLOSE", "CHILD_NEGATIVE_CONTROL", "CHILD_PACKET", "CHILD_WORKER", "CHILD_JOIN", "CHILD_OUTPUT":
		return code
	default:
		return "CHILD_UNCLASSIFIED"
	}
}
func (e fdMeasurementExecFailure) Unwrap() error { return errCleanup }

// Per-call portable faults only; the native entry always uses zero operations.
// Faults occur AFTER the actual operation (including actual close/read joins).
// The Start seam is used only by portable tests for actual failed Start cases.
// No mutable global or installed/product caller can substitute these operations.
type fdMeasurementExecOps struct {
	start func(*exec.Cmd) error
	fault func(fdMeasurementExecStage) error
}

func (o fdMeasurementExecOps) failed(s fdMeasurementExecStage, err error) bool {
	if err != nil {
		return true
	}
	return o.fault != nil && o.fault(s) != nil
}

// Measurement-only owned exec. Every real Start/Wait/reader/watch/close joins;
// no automatic os/exec copy loop, diagnostic capture or parsed-PID signaling.
// It cannot grant fixture custody or descendant absence on failed execution.
func runFDMeasurementChild(ctx context.Context, args []string, extra []*os.File, started func(*os.Process) error, want string) error {
	return runFDMeasurementChildOps(ctx, args, extra, started, want, fdMeasurementExecOps{})
}
func runFDMeasurementChildOps(ctx context.Context, args []string, extra []*os.File, started func(*os.Process) error, want string, ops fdMeasurementExecOps) (err error) {
	if !inheritedPacketContext(ctx) || len(args) < 1 || len(extra) > 1 {
		return errClient
	}
	path, e := os.Executable()
	if e != nil {
		return errClient
	}
	var failure fdMeasurementExecFailure
	var ends [6]*os.File
	closeStage := [6]fdMeasurementExecStage{fdExecCloseChildInput, fdExecCloseParentInput, fdExecCloseParentOutput, fdExecCloseChildOutput, fdExecCloseParentError, fdExecCloseChildError}
	closeAt := func(i int) {
		f := ends[i]
		ends[i] = nil
		if f != nil && ops.failed(closeStage[i], f.Close()) {
			failure.record(closeStage[i])
		}
	}
	defer func() {
		for i := range ends {
			closeAt(i)
		}
		if failure.first != fdExecNone {
			err = failure
		}
	}()
	for i := 0; i < 3; i++ {
		r, w, e := os.Pipe()
		ends[2*i], ends[2*i+1] = r, w
		if ops.failed(fdExecPipe, e) || r == nil || w == nil {
			failure.record(fdExecPipe)
			return nil
		}
	}
	d, _ := ctx.Deadline()
	for _, i := range []int{1, 2, 4} {
		if ops.failed(fdExecDeadline, ends[i].SetDeadline(d)) {
			failure.record(fdExecDeadline)
			return nil
		}
	}
	cmd := exec.Command(path, args...) // #nosec G204 -- exact self test binary with fixed selectors supplied only by reviewed tests; no installed/product caller, shell or external path. See M2-native-fd-measurement.md.
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}
	cmd.Dir = "/"
	cmd.ExtraFiles = slices.Clone(extra)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = ends[0], ends[3], ends[5]
	if !liveContext(ctx) {
		failure.record(fdExecContext)
		return nil
	}
	start := cmd.Start
	if ops.start != nil {
		start = func() error { return ops.start(cmd) }
	}
	if e := start(); e != nil {
		stage := fdExecStart
		if errors.Is(e, syscall.EBADF) {
			stage = fdExecStartBadFD
		}
		failure.record(stage)
		if cmd.Process != nil {
			if e := cmd.Process.Kill(); e != nil && !errors.Is(e, os.ErrProcessDone) {
				failure.record(fdExecKill)
			}
			if cmd.Wait() != nil {
				failure.record(fdExecFailedStartWait)
			}
		}
		return nil
	}
	// Publish only the real retained process; cancellation never reads Cmd while
	// Start may be assigning Process. os.Process serializes Signal with Wait.
	parents := [3]*os.File{ends[1], ends[2], ends[4]}
	done := make(chan struct{})
	var watchKillErr error
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		for _, f := range parents {
			_ = f.SetDeadline(time.Now())
		}
		watchKillErr = cmd.Process.Kill()
	})
	defer func() {
		if stop() {
			close(done)
		}
		<-done
		if watchKillErr != nil && !errors.Is(watchKillErr, os.ErrProcessDone) {
			failure.record(fdExecKill)
		}
	}()
	for _, i := range []int{0, 3, 5} {
		closeAt(i)
	}
	var out, diagnostic []byte
	var outErr, diagnosticErr error
	var readers sync.WaitGroup
	readers.Add(2)
	go func() {
		defer readers.Done()
		out, outErr = io.ReadAll(io.LimitReader(parents[1], 257))
		if ops.failed(fdExecStdoutRead, outErr) {
			outErr = errCleanup
		}
	}()
	go func() {
		defer readers.Done()
		diagnostic, diagnosticErr = io.ReadAll(io.LimitReader(parents[2], 1))
		if ops.failed(fdExecStderrRead, diagnosticErr) {
			diagnosticErr = errCleanup
		}
	}()
	kill := func() {
		if e := cmd.Process.Kill(); e != nil && !errors.Is(e, os.ErrProcessDone) {
			failure.record(fdExecKill)
		}
	}
	n, e := parents[0].Write([]byte(fdProbeInput))
	if ops.failed(fdExecInput, e) || n != len(fdProbeInput) {
		failure.record(fdExecInput)
		kill()
	}
	closeAt(1)
	if started != nil && started(cmd.Process) != nil {
		failure.record(fdExecCallback)
		kill()
	}
	waitErr := cmd.Wait()
	readers.Wait()
	if waitErr != nil {
		failure.record(fdExecWait)
		failure.child = fdMeasurementChildDiagnostic(out)
	}
	if cmd.ProcessState == nil || !cmd.ProcessState.Success() {
		failure.record(fdExecState)
	}
	if outErr != nil {
		failure.record(fdExecStdoutRead)
	}
	if diagnosticErr != nil {
		failure.record(fdExecStderrRead)
	}
	if len(out) > 256 {
		failure.record(fdExecStdoutBound)
	}
	if string(out) != want {
		failure.record(fdExecStdoutMismatch)
	}
	if len(diagnostic) != 0 {
		failure.record(fdExecStderrPresent)
	}
	if !liveContext(ctx) {
		failure.record(fdExecContext)
	}
	return nil
}
func TestFDMeasurementHostChild(t *testing.T) {
	if len(os.Args) != 6 || os.Args[1] != "-test.run=^TestFDMeasurementHostChild$" || os.Args[2] != "-test.timeout=4s" || os.Args[3] != "--" || os.Args[4] != "aervium-fd-host-child-v1" {
		t.Skip("exact host helper only")
	}
	if !packetMeasurementEnvironment(os.Environ()) {
		t.Fatal("inherited environment")
	}
	if wd, e := os.Getwd(); e != nil || wd != "/" {
		t.Fatal("working directory")
	}
	b, e := io.ReadAll(io.LimitReader(os.Stdin, 32))
	if e != nil || string(b) != fdProbeInput {
		t.Fatal("explicit stdin and clean EOF")
	}
	switch os.Args[5] {
	case "stdio":
	case "stderr":
		if _, e := os.Stderr.WriteString("x"); e != nil {
			t.Fatal("helper stderr")
		}
	case "oversized":
		if _, e := os.Stdout.Write(make([]byte, 257)); e != nil {
			t.Fatal("helper overflow")
		}
	case "nonzero":
		os.Exit(2)
	case "native-layout-rejection":
		_, _ = os.Stdout.WriteString("--- FAIL: TestNativeFDMeasurementChild (0.01s)\n    fd_measurement_freebsd_amd64_test.go:198: CHILD_LAYOUT_STDIO\nFAIL\n")
		os.Exit(1)
	case "private-rejection":
		_, _ = os.Stdout.WriteString("private-canary FD/PID/path/credential\n")
		os.Exit(1)
	case "pending":
		time.Sleep(10 * time.Second)
	default:
		t.Fatal("helper stage")
	}
	if n, e := os.Stdout.WriteString("fd-probe-ok\n"); e != nil || n != 12 {
		t.Fatal("explicit stdout")
	}
}
func TestFDMeasurementOwnedHostExec(t *testing.T) {
	args := []string{"-test.run=^TestFDMeasurementHostChild$", "-test.timeout=4s", "--", "aervium-fd-host-child-v1", "stdio"}
	t.Run("stdio-env-dir-wait-eof", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if e := runFDMeasurementChild(ctx, args, nil, nil, fdProbeOutput); e != nil {
			t.Fatal("owned host exec")
		}
	})
	t.Run("pending-start-callback-cancel-late-nil", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		entered, release, returned := make(chan struct{}), make(chan struct{}), make(chan error, 1)
		go func() {
			returned <- runFDMeasurementChild(ctx, args, nil, func(*os.Process) error { close(entered); <-release; return nil }, fdProbeOutput)
		}()
		<-entered
		cancel()
		select {
		case <-returned:
			t.Fatal("unjoined real callback")
		default:
		}
		close(release)
		if e := <-returned; e == nil {
			t.Fatal("late nil revived canceled subprocess")
		}
	})
	for _, stage := range []string{"stderr", "oversized", "nonzero", "pending"} {
		t.Run(stage, func(t *testing.T) {
			budget := 5 * time.Second
			if stage == "pending" {
				budget = 100 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), budget)
			defer cancel()
			a := slices.Clone(args)
			a[4] = stage
			if e := runFDMeasurementChild(ctx, a, nil, nil, fdProbeOutput); e == nil {
				t.Fatal("fault admitted success")
			}
		})
	}
	t.Run("wrong-output", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if e := runFDMeasurementChild(ctx, args, nil, nil, "wrong\n"); e == nil {
			t.Fatal("partial/wrong result")
		}
	})
	for _, tc := range []struct{ stage, code string }{
		{"native-layout-rejection", "CHILD_LAYOUT_STDIO"},
		{"private-rejection", "CHILD_UNCLASSIFIED"},
	} {
		t.Run(tc.stage, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			a := slices.Clone(args)
			a[4] = tc.stage
			e := runFDMeasurementChild(ctx, a, nil, nil, fdProbeOutput)
			if e == nil || !errors.Is(e, errCleanup) || !strings.Contains(e.Error(), tc.code) {
				t.Fatal("real failed child lost redacted diagnostic or cleanup failure")
			}
		})
	}
}

func TestFDMeasurementParentOperations(t *testing.T) {
	args := []string{"-test.run=^TestFDMeasurementHostChild$", "-test.timeout=4s", "--", "aervium-fd-host-child-v1", "stdio"}
	run := func(t *testing.T, stage string, want string, ops fdMeasurementExecOps) fdMeasurementExecFailure {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		a := slices.Clone(args)
		a[4] = stage
		err := runFDMeasurementChildOps(ctx, a, nil, nil, want, ops)
		var failure fdMeasurementExecFailure
		if !errors.Is(err, errCleanup) || !errors.As(err, &failure) || failure.first == fdExecNone {
			t.Fatal("parent fault did not remain a classified failure")
		}
		if strings.Contains(err.Error(), "private-canary") || len(err.Error()) > 1024 {
			t.Fatal("unbounded/private parent diagnostic")
		}
		return failure
	}
	t.Run("actual-start-failure", func(t *testing.T) {
		missing := t.TempDir() + "/private-canary"
		closes := 0
		f := run(t, "stdio", fdProbeOutput, fdMeasurementExecOps{
			start: func(cmd *exec.Cmd) error { cmd.Path = missing; return cmd.Start() },
			fault: func(s fdMeasurementExecStage) error {
				if s >= fdExecCloseChildInput && s <= fdExecCloseChildError {
					closes++
				}
				return nil
			},
		})
		if f.first != fdExecStart || closes != 6 {
			t.Fatal("Start failure lost stage or actual pipe closes")
		}
	})
	t.Run("start-badfd-class", func(t *testing.T) {
		f := run(t, "stdio", fdProbeOutput, fdMeasurementExecOps{start: func(*exec.Cmd) error { return &os.SyscallError{Syscall: "private-canary", Err: syscall.EBADF} }})
		if f.first != fdExecStartBadFD {
			t.Fatal("Start EBADF classification lost")
		}
	})
	for _, stage := range []fdMeasurementExecStage{fdExecPipe, fdExecDeadline, fdExecInput, fdExecStdoutRead, fdExecStderrRead, fdExecCloseParentOutput} {
		t.Run(stage.code(), func(t *testing.T) {
			f := run(t, "stdio", fdProbeOutput, fdMeasurementExecOps{fault: func(s fdMeasurementExecStage) error {
				if s == stage {
					return errors.New("private-canary")
				}
				return nil
			}})
			if f.first != stage {
				t.Fatal("actual operation fault lost first stage")
			}
		})
	}
	for _, tc := range []struct {
		child, want string
		first       fdMeasurementExecStage
	}{
		{"stdio", "wrong\n", fdExecStdoutMismatch},
		{"stderr", fdProbeOutput, fdExecStderrPresent},
		{"oversized", fdProbeOutput, fdExecStdoutBound},
		{"nonzero", fdProbeOutput, fdExecWait},
	} {
		t.Run(tc.first.code(), func(t *testing.T) {
			if f := run(t, tc.child, tc.want, fdMeasurementExecOps{}); f.first != tc.first {
				t.Fatal("independent real output/Wait stage lost")
			}
		})
	}
	for _, tc := range []struct{ child, code string }{{"native-layout-rejection", "CHILD_LAYOUT_STDIO"}, {"private-rejection", "CHILD_UNCLASSIFIED"}} {
		t.Run("child-and-close-"+tc.code, func(t *testing.T) {
			f := run(t, tc.child, fdProbeOutput, fdMeasurementExecOps{fault: func(s fdMeasurementExecStage) error {
				if s == fdExecCloseParentOutput {
					return errors.New("private-canary")
				}
				return nil
			}})
			if f.first != fdExecWait || f.child != tc.code || f.observed&(1<<fdExecCloseParentOutput) == 0 || !strings.Contains(f.Error(), tc.code) || !strings.Contains(f.Error(), fdExecCloseParentOutput.code()) {
				t.Fatal("deferred close replaced primary child/Wait or lost cleanup failure")
			}
		})
	}
	t.Run("early-close-and-later-child", func(t *testing.T) {
		f := run(t, "native-layout-rejection", fdProbeOutput, fdMeasurementExecOps{fault: func(s fdMeasurementExecStage) error {
			if s == fdExecCloseChildInput {
				return errors.New("private-canary")
			}
			return nil
		}})
		if f.first != fdExecCloseChildInput || f.child != "CHILD_LAYOUT_STDIO" || f.observed&(1<<fdExecWait) == 0 {
			t.Fatal("earlier close or later child diagnostic discarded")
		}
	})
	t.Run("deadline-and-actual-joins", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		a := slices.Clone(args)
		a[4] = "pending"
		closes := 0
		err := runFDMeasurementChildOps(ctx, a, nil, nil, fdProbeOutput, fdMeasurementExecOps{fault: func(s fdMeasurementExecStage) error {
			if s >= fdExecCloseChildInput && s <= fdExecCloseChildError {
				closes++
			}
			return nil
		}})
		var f fdMeasurementExecFailure
		if !errors.As(err, &f) || f.observed&(1<<fdExecContext) == 0 || closes != 6 {
			t.Fatal("deadline lost fixed failure or owned close joins")
		}
	})
	t.Run("closed-formatting", func(t *testing.T) {
		f := fdMeasurementExecFailure{first: 255, observed: ^uint32(0), child: "private-canary"}
		if strings.Contains(f.Error(), "private-canary") || !strings.Contains(f.Error(), "PARENT_UNCLASSIFIED") || !strings.Contains(f.Error(), "CHILD_UNCLASSIFIED") || len(f.Error()) > 1024 {
			t.Fatal("unknown/private diagnostic escaped")
		}
		for _, code := range []string{"CHILD_ENTRY", "CHILD_ORIGINAL", "CHILD_KQUEUE_CREATE", "CHILD_LAYOUT_STDIO", "CHILD_NEGATIVE_CONTROL"} {
			if fdMeasurementClosedChildCode(code) != code {
				t.Fatal("known closed child classification lost")
			}
		}
	})
}
