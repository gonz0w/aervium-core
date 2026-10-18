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

// Measurement-only owned exec. Every real Start/Wait/reader/watch/close joins;
// no automatic os/exec copy loop, diagnostic capture or parsed-PID signaling.
// It cannot grant fixture custody or descendant absence on failed execution.
func runFDMeasurementChild(ctx context.Context, args []string, extra []*os.File, started func(*os.Process) error, want string) (err error) {
	if !inheritedPacketContext(ctx) || len(args) < 1 || len(extra) > 1 {
		return errClient
	}
	path, e := os.Executable()
	if e != nil {
		return errClient
	}
	var ends [6]*os.File
	closeAt := func(i int) {
		f := ends[i]
		ends[i] = nil
		if f != nil && f.Close() != nil {
			err = errCleanup
		}
	}
	defer func() {
		for i := range ends {
			closeAt(i)
		}
	}()
	for i := 0; i < 3; i++ {
		r, w, e := os.Pipe()
		ends[2*i], ends[2*i+1] = r, w
		if e != nil || r == nil || w == nil {
			return errCleanup
		}
	}
	d, _ := ctx.Deadline()
	for _, i := range []int{1, 2, 4} {
		if ends[i].SetDeadline(d) != nil {
			return errCleanup
		}
	}
	cmd := exec.Command(path, args...) // #nosec G204 -- exact self test binary with fixed selectors supplied only by reviewed tests; no installed/product caller, shell or external path. See M2-native-fd-measurement.md.
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}
	cmd.Dir = "/"
	cmd.ExtraFiles = slices.Clone(extra)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = ends[0], ends[3], ends[5]
	if !liveContext(ctx) {
		return errClient
	}
	if e := cmd.Start(); e != nil {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
		return errCleanup
	}
	// Publish only the real retained process; cancellation never reads Cmd while
	// Start may be assigning Process. os.Process serializes Signal with Wait.
	parents := [3]*os.File{ends[1], ends[2], ends[4]}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		for _, f := range parents {
			_ = f.SetDeadline(time.Now())
		}
		_ = cmd.Process.Kill()
	})
	defer func() {
		if stop() {
			close(done)
		}
		<-done
	}()
	for _, i := range []int{0, 3, 5} {
		closeAt(i)
	}
	var out, diagnostic []byte
	var outErr, diagnosticErr error
	var readers sync.WaitGroup
	readers.Add(2)
	go func() { defer readers.Done(); out, outErr = io.ReadAll(io.LimitReader(parents[1], 257)) }()
	go func() { defer readers.Done(); diagnostic, diagnosticErr = io.ReadAll(io.LimitReader(parents[2], 1)) }()
	if n, e := parents[0].Write([]byte(fdProbeInput)); e != nil || n != len(fdProbeInput) {
		err = errCleanup
		_ = cmd.Process.Kill()
	}
	closeAt(1)
	if started != nil && started(cmd.Process) != nil {
		err = errCleanup
		_ = cmd.Process.Kill()
	}
	waitErr := cmd.Wait()
	readers.Wait()
	if waitErr != nil {
		return fdMeasurementChildError{fdMeasurementChildDiagnostic(out)}
	}
	if cmd.ProcessState == nil || !cmd.ProcessState.Success() || outErr != nil || diagnosticErr != nil || string(out) != want || len(diagnostic) != 0 || !liveContext(ctx) {
		return errCleanup
	}
	return err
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
			if e == nil || !errors.Is(e, errCleanup) || e.Error() != "measurement child rejected: "+tc.code {
				t.Fatal("real failed child lost redacted diagnostic or cleanup failure")
			}
		})
	}
}
