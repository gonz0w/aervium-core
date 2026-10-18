// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"context"
	"io"
	"os"
	"os/exec"
	"slices"
	"sync"
	"testing"
	"time"
)

const fdProbeInput = "fd-probe\n"
const fdProbeOutput = "fd-probe-ok\nPASS\n"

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
	if waitErr != nil || cmd.ProcessState == nil || !cmd.ProcessState.Success() || outErr != nil || diagnosticErr != nil || string(out) != want || len(diagnostic) != 0 || !liveContext(ctx) {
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
}
