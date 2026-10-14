// SPDX-License-Identifier: BSD-3-Clause

// Package catalogprocess contains private client and host-fixture primitives.
// Its synthetic Owner composes bounded receive, command and cleanup paths without
// native launch, credential, source, server or VM authority. No exported/native
// constructor accepts operator input or supplied metadata as that authority.
package catalogprocess

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gonz0w/aervium-core/internal/catalogworker"
)

type outputGuard interface {
	Observe([]byte) ([]byte, error)
	EOF() error
	Complete() bool
	Remaining() int
	CanCommand(byte) bool
	Commit(byte) error
	ReadyPID() (int64, error)
}

var errClient = errors.New("protected-role client incomplete")
var errCleanup = errors.New("protected-role client cleanup unconfirmed")

const outputBytes = 16384

// Strong roots are registered before any resource factory or Start. An uncertain
// attempt is process-terminal: no production reset/retry or GC release API.
var roots = struct {
	sync.Mutex
	held map[*client]struct{}
}{held: make(map[*client]struct{})}

type hooks struct {
	command func() (*exec.Cmd, error)
	pipe    func() (*os.File, *os.File, error)
	start   func(*exec.Cmd) error
	wait    func(*exec.Cmd) (bool, error)
	kill    func(*os.Process) error
	close   func(*os.File) error
	read    func(*os.File, []byte) (int, error)
	write   func(*os.File, []byte) (int, error)
}

func defaults(command func() (*exec.Cmd, error)) hooks {
	return hooks{command: command, pipe: os.Pipe,
		start: func(c *exec.Cmd) error { return c.Start() },
		wait: func(c *exec.Cmd) (bool, error) {
			e := c.Wait()
			return c.ProcessState != nil && c.ProcessState.Success(), e
		},
		kill: func(p *os.Process) error { return p.Kill() }, close: func(f *os.File) error { return f.Close() }, read: func(f *os.File, b []byte) (int, error) { return f.Read(b) }, write: func(f *os.File, b []byte) (int, error) { return f.Write(b) }}
}

type endpoint struct {
	file   *os.File
	once   sync.Once
	err    error
	close  func(*os.File) error
	closed atomic.Bool
}

func (e *endpoint) finish() error {
	if e == nil {
		return nil
	}
	e.once.Do(func() {
		e.closed.Store(true)
		if e.close(e.file) != nil {
			e.err = errCleanup
		}
	})
	return e.err
}

type client struct {
	mu, readMu, writeMu, deadlineMu                         sync.Mutex
	ctx                                                     context.Context
	cancel                                                  context.CancelFunc
	deadline                                                time.Time
	h                                                       hooks
	ends                                                    [6]*endpoint // stdin read/write, stdout read/write, stderr read/write
	process                                                 *os.Process
	startReturned, waitReturned                             bool
	waitOK, waitReaped, stdoutEOF, stderrEOF                bool
	command                                                 int
	err                                                     error
	data                                                    [outputBytes]byte
	received, consumed                                      int
	arrival                                                 outputGuard
	passive                                                 bool
	changed                                                 chan struct{}
	startDone, waitDone, outDone, diagnosticDone, watchDone chan struct{}
	stop                                                    func() bool
	killOnce, joinOnce                                      sync.Once
	result                                                  error
	killFailed                                              bool
}

func (c *client) String() string   { return "[protected-role client redacted]" }
func (c *client) GoString() string { return c.String() }
func (c *client) signal()          { close(c.changed); c.changed = make(chan struct{}) }
func (c *client) fail()            { c.mu.Lock(); c.err = errCleanup; c.signal(); c.mu.Unlock(); c.cancel() }

// startClient is only the private scheduling seam. No production constructor
// binds a command/authority yet. The context must begin before this call; native
// installation/source/identity/fixture and response validation are later work.
func startClient(ctx context.Context, h hooks) (*client, error) {
	return start(ctx, h, nil, false)
}

// startFramedClient adds receive validation to the private host scheduling seam.
// It still supplies no native constructor or full fixture Owner authority.
func startFramedClient(ctx context.Context, h hooks) (*client, error) {
	return start(ctx, h, &catalogworker.Arrival{}, false)
}

// startObserverClient is a private host lifecycle seam, not a native launcher.
// The distinct guard has no worker command allowance; stdin must reach EOF.
func startObserverClient(ctx context.Context, h hooks) (*client, error) {
	return start(ctx, h, &observerArrival{}, true)
}
func start(ctx context.Context, h hooks, arrival outputGuard, passive bool) (*client, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, errClient
	}
	d, ok := ctx.Deadline()
	if !ok || time.Until(d) <= 0 || time.Until(d) > 5*time.Second {
		return nil, errClient
	}
	if h.command == nil || h.pipe == nil || h.start == nil || h.wait == nil || h.kill == nil || h.close == nil || h.read == nil || h.write == nil {
		return nil, errClient
	}
	work, cancel := context.WithCancel(ctx)
	c := &client{ctx: work, cancel: cancel, deadline: d, h: h, arrival: arrival, passive: passive, changed: make(chan struct{}), startDone: make(chan struct{}), waitDone: make(chan struct{}), outDone: make(chan struct{}), diagnosticDone: make(chan struct{}), watchDone: make(chan struct{})}
	roots.Lock()
	if len(roots.held) != 0 {
		roots.Unlock()
		cancel()
		return nil, errCleanup
	}
	roots.held[c] = struct{}{}
	roots.Unlock()
	// Preparation is synchronous, but the strong root also retains a blocked
	// private factory. Never fabricate a completion for that callback.
	cmd, e := h.command()
	if c.ctx.Err() != nil || e != nil || cmd == nil || cmd.Process != nil || cmd.Stdin != nil || cmd.Stdout != nil || cmd.Stderr != nil || len(cmd.ExtraFiles) != 0 || cmd.SysProcAttr != nil || cmd.Cancel != nil || cmd.WaitDelay != 0 {
		return c, c.preparationFailed()
	}
	for i := 0; i < 3; i++ {
		if c.ctx.Err() != nil {
			return c, c.preparationFailed()
		}
		r, w, e := h.pipe()
		if r != nil {
			c.ends[2*i] = &endpoint{file: r, close: h.close}
		}
		if w != nil {
			c.ends[2*i+1] = &endpoint{file: w, close: h.close}
		}
		if e != nil || r == nil || w == nil {
			return c, c.preparationFailed()
		}
	}
	for _, i := range []int{1, 2, 4} {
		if c.ends[i].file.SetDeadline(d) != nil {
			return c, c.preparationFailed()
		}
	}
	if c.ctx.Err() != nil {
		return c, c.preparationFailed()
	}
	cmd.Stdin = c.ends[0].file
	cmd.Stdout = c.ends[3].file
	cmd.Stderr = c.ends[5].file
	c.mu.Lock()
	c.stop = context.AfterFunc(work, func() { defer close(c.watchDone); c.interrupt() })
	c.mu.Unlock()
	go c.stdout()
	go c.stderr()
	go c.launch(cmd)
	return c, nil
}
func (c *client) preparationFailed() error {
	c.err = errCleanup
	c.cancel()
	failed := false
	for _, e := range c.ends {
		if e.finish() != nil {
			failed = true
		}
	}
	close(c.startDone)
	close(c.waitDone)
	close(c.outDone)
	close(c.diagnosticDone)
	close(c.watchDone)
	c.stop = func() bool { return false }
	c.result = errCleanup
	// Only a known never-started, fully closed preparation can drop its root.
	if !failed {
		roots.Lock()
		delete(roots.held, c)
		roots.Unlock()
	}
	return errCleanup
}
func (c *client) launch(cmd *exec.Cmd) {
	var e error
	if c.ctx.Err() != nil {
		e = errClient
	} else {
		e = c.h.start(cmd)
	}
	c.mu.Lock()
	c.process = cmd.Process
	c.startReturned = true
	p := c.process
	c.mu.Unlock()
	if p != nil {
		go func() {
			ok, e := c.h.wait(cmd)
			c.mu.Lock()
			c.waitReaped = cmd.ProcessState != nil
			c.waitOK = ok && e == nil && c.waitReaped
			c.waitReturned = true
			c.signal()
			c.mu.Unlock()
			if !ok || e != nil {
				c.fail()
			}
			close(c.waitDone)
		}()
	} else {
		close(c.waitDone)
	}
	for _, i := range []int{0, 3, 5} {
		if c.ends[i].finish() != nil {
			c.fail()
		}
	}
	if c.passive && c.ends[1].finish() != nil {
		c.fail()
	}
	if e != nil || p == nil {
		c.fail()
	}
	if c.ctx.Err() != nil {
		c.interrupt()
	}
	close(c.startDone)
}
func (c *client) interrupt() {
	c.mu.Lock()
	p := c.process
	reaped := c.waitReturned
	c.err = errCleanup
	c.signal()
	c.mu.Unlock()
	// Wake file I/O before possibly blocking Kill/Close; join owns their results.
	c.deadlineMu.Lock()
	for _, i := range []int{1, 2, 4} {
		if c.ends[i] != nil && !c.ends[i].closed.Load() {
			_ = c.ends[i].file.SetDeadline(time.Now())
		}
	}
	c.deadlineMu.Unlock()
	if p != nil && !reaped {
		c.killOnce.Do(func() { c.killFailed = c.h.kill(p) != nil })
	}
	if c.ends[1] != nil {
		_ = c.ends[1].finish()
	}
}
func (c *client) stdout() {
	defer close(c.outDone)
	var b [512]byte
	for {
		c.mu.Lock()
		remaining := outputBytes - c.received
		if c.arrival != nil {
			remaining = c.arrival.Remaining()
		}
		c.mu.Unlock()
		nmax := min(len(b), remaining)
		if nmax == 0 {
			nmax = 1
		} // bounded exact-limit EOF probe
		n, e := c.h.read(c.ends[2].file, b[:nmax])
		if n < 0 || n > nmax || n > remaining || (e != nil && e != io.EOF) || (n == 0 && e == nil) {
			c.fail()
			return
		}
		c.mu.Lock()
		accepted := b[:n]
		invalid := false
		if c.arrival != nil {
			var err error
			accepted, err = c.arrival.Observe(accepted)
			invalid = err != nil
			if e == io.EOF && !invalid {
				invalid = c.arrival.EOF() != nil
			}
		}
		if !invalid && len(accepted) > 0 {
			copy(c.data[c.received:], accepted)
			c.received += len(accepted)
			c.signal()
		}
		if e == io.EOF && !invalid {
			c.stdoutEOF = true
			c.signal()
		}
		if invalid {
			c.err = errCleanup
			c.signal()
		}
		c.mu.Unlock()
		if invalid {
			c.fail()
			return
		}
		if e == io.EOF {
			return
		}
		if e != nil || n == 0 {
			c.fail()
			return
		}
	}
}
func (c *client) stderr() {
	defer close(c.diagnosticDone)
	var b [1]byte // no diagnostic retained
	n, e := c.h.read(c.ends[4].file, b[:])
	if n == 0 && e == io.EOF {
		c.mu.Lock()
		c.stderrEOF = true
		c.signal()
		c.mu.Unlock()
		return
	}
	c.fail()
}

// operation interrupts cancellation while an I/O method is active. Tightened
// pipe deadlines remain sticky after the call; join also checks that deadline.
func (c *client) operation(ctx context.Context) (func(), error) {
	if ctx == nil || ctx.Err() != nil {
		c.fail()
		return nil, errClient
	}
	c.deadlineMu.Lock()
	c.mu.Lock()
	if d, ok := ctx.Deadline(); ok && d.Before(c.deadline) {
		c.deadline = d
	}
	d := c.deadline
	bad := c.err != nil || c.ctx.Err() != nil || !time.Now().Before(d)
	c.mu.Unlock()
	if !bad {
		for _, i := range []int{1, 2, 4} {
			if c.ends[i] == nil {
				bad = true
				break
			}
			if i == 1 && c.ends[i].closed.Load() {
				continue
			}
			if c.ends[i].file.SetDeadline(d) != nil {
				bad = true
				break
			}
		}
	}
	c.deadlineMu.Unlock()
	if bad {
		c.fail()
		return nil, errClient
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(done); c.fail() })
	return func() {
		if stop() {
			close(done)
		}
		<-done
	}, nil
}
func (c *client) read(ctx context.Context, p []byte) (int, error) {
	if !c.readMu.TryLock() {
		c.fail()
		return 0, errClient
	}
	defer c.readMu.Unlock()
	end, e := c.operation(ctx)
	if e != nil {
		return 0, e
	}
	defer end()
	// No partial output or EOF is deliverable before Start has returned and
	// launch has recorded its actual handle/error and closed child endpoints.
	select {
	case <-c.startDone:
	case <-c.ctx.Done():
		c.fail()
		return 0, errClient
	case <-ctx.Done():
		c.fail()
		return 0, errClient
	}
	for {
		c.mu.Lock()
		if c.err != nil || c.ctx.Err() != nil || !time.Now().Before(c.deadline) {
			c.mu.Unlock()
			c.fail()
			return 0, errClient
		}
		if c.consumed < c.received {
			n := copy(p, c.data[c.consumed:c.received])
			c.consumed += n
			c.mu.Unlock()
			return n, nil
		}
		if c.stdoutEOF {
			c.mu.Unlock()
			return 0, io.EOF
		}
		change := c.changed
		c.mu.Unlock()
		select {
		case <-change:
		case <-c.ctx.Done():
			c.fail()
			return 0, errClient
		case <-ctx.Done():
			c.fail()
			return 0, errClient
		}
	}
}
func (c *client) write(ctx context.Context, b []byte) (int, error) {
	if !c.writeMu.TryLock() {
		c.fail()
		return 0, errClient
	}
	defer c.writeMu.Unlock()
	end, e := c.operation(ctx)
	if e != nil {
		return 0, e
	}
	defer end()
	expected := byte(0)
	c.mu.Lock()
	switch c.command {
	case 0:
		expected = '0'
	case 1:
		expected = '1'
	case 2:
		expected = '2'
	case 3:
		expected = '3'
	case 4:
		expected = 'C'
	}
	armed := c.arrival == nil || c.arrival.CanCommand(expected)
	c.mu.Unlock()
	if len(b) != 1 || expected == 0 || b[0] != expected || !armed {
		c.fail()
		return 0, errClient
	}
	n, e := c.h.write(c.ends[1].file, b)
	if n != 1 || e != nil {
		c.fail()
		return 0, errClient
	}
	c.mu.Lock()
	committed := c.arrival == nil || c.arrival.Commit(expected) == nil
	if committed {
		c.command++
	}
	live := committed && c.err == nil && c.ctx.Err() == nil && time.Now().Before(c.deadline)
	c.mu.Unlock()
	// C's successful write arms closed; close the sole writer before returning.
	// A close error is sticky even if closed/EOF were observed concurrently.
	if expected == 'C' && c.ends[1].finish() != nil {
		c.fail()
		return 0, errClient
	}
	if !live {
		c.fail()
		return 0, errClient
	}
	return 1, nil
}

// join confirms only client resources. It is NOT Owner.Finish or a permission
// to emit an artifact. Any failed initiated attempt keeps its root until process
// shutdown; eventual child EOF/Wait cannot establish foreign-writer/server proof.
func (c *client) join() error {
	c.joinOnce.Do(func() {
		c.mu.Lock()
		graceful := c.err == nil && (c.command == 5 && !c.passive || c.command == 0 && c.passive && c.ends[1] != nil && c.ends[1].closed.Load())
		c.mu.Unlock()
		if !graceful {
			c.fail()
		}
		<-c.startDone
		<-c.waitDone
		<-c.outDone
		<-c.diagnosticDone
		if c.stop() {
			close(c.watchDone)
		}
		<-c.watchDone
		// Cancellation has already interrupted I/O. Join methods and their
		// temporary cancellation watches too, without holding the state mutex.
		c.readMu.Lock()
		defer c.readMu.Unlock()
		c.writeMu.Lock()
		defer c.writeMu.Unlock()
		closeFailed := false
		for _, e := range c.ends {
			if e.finish() != nil {
				closeFailed = true
			}
		}
		c.mu.Lock()
		ok := graceful && c.err == nil && c.ctx.Err() == nil && time.Now().Before(c.deadline) && c.startReturned && !c.killFailed && c.waitOK && c.stdoutEOF && c.stderrEOF && !closeFailed && (c.arrival == nil || c.arrival.Complete())
		c.mu.Unlock()
		c.cancel()
		if ok {
			roots.Lock()
			delete(roots.held, c)
			roots.Unlock()
		} else {
			c.result = errCleanup
		}
	})
	return c.result
}
