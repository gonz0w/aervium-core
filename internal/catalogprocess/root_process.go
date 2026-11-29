// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"io"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"time"

	"github.com/gonz0w/aervium-core/internal/catalogroles"
)

// Separate root launch boundary: frozen worker start/override rules are unchanged.
// Hooks/route/source callbacks are scheduling seams and provide NO native
// identity, source, target, binary/profile, server or fixture admission.
type rootLaunchRoute interface {
	childFile() *os.File
	handed() error
	bind(context.Context, *os.Process) (*packetEndpoint, error)
	close() error
}
type rootProcessOps struct {
	h        hooks
	guard    func(context.Context) error
	validate func(*exec.Cmd, rootLaunchRoute) bool
	route    func(context.Context) (rootLaunchRoute, error)
	stop     func(*os.Process) error
}
type rootProcess struct{ state *rootProcessState }
type rootProcessState struct {
	mu                                                                    sync.Mutex
	ctx                                                                   context.Context
	cancel                                                                context.CancelFunc
	ops                                                                   rootProcessOps
	kind, peer                                                            string
	full                                                                  bool
	route                                                                 rootLaunchRoute
	packet                                                                *packetEndpoint
	ends                                                                  [6]*endpoint
	process                                                               *os.Process
	startReturned, waitReturned, waitReaped, waitOK, stdoutEOF, stderrEOF bool
	failed, uncertain, stopRequested                                      bool
	data                                                                  []byte
	used, diagnosticBytes                                                 int
	stdoutHash, stderrHash                                                hash.Hash
	startDone, waitDone, outDone, errDone, wallDone                       chan struct{}
	stopWall                                                              func() bool
	killOnce, stopOnce, joinOnce                                          sync.Once
	joinErr                                                               error
}

var rootProcessRoots = struct {
	sync.Mutex
	held map[*rootProcessState]struct{}
}{held: make(map[*rootProcessState]struct{})}

func (*rootProcess) String() string     { return "[root process redacted]" }
func (p *rootProcess) GoString() string { return p.String() }

// Construct fixed helper metadata only. This grants no native source, root,
// credential, route or Start authority; the native owner supplies and rechecks it.
func rootHelperCommand(kind, peer string, full bool, deadline time.Time) (*exec.Cmd, error) {
	remaining := time.Until(deadline)
	if (kind != "owner" && kind != "observer") || (peer != "runtime" && peer != "migrator") || deadline.UnixNano() <= 0 || remaining <= 0 || remaining > 5*time.Second {
		return nil, errInstalled
	}
	var c *exec.Cmd
	if full && kind == "owner" {
		c = exec.Command("/usr/local/libexec/aervium-schema-full-owner-v1", peer, strconv.FormatInt(deadline.UnixNano(), 10)) // #nosec G204 G702 -- fixed binary, exact peer enum and positive original <=5s decimal deadline; separate argv/no shell. Native source/root/route and exact Cmd rechecked before Start; see M2-observer-workspace-2026-10-23.md.
	} else if full {
		c = exec.Command("/usr/local/libexec/aervium-schema-full-observer-v1", peer, strconv.FormatInt(deadline.UnixNano(), 10)) // #nosec G204 G702 -- fixed binary, exact peer enum and positive original <=5s decimal deadline; separate argv/no shell. Native source/root/route and exact Cmd rechecked before Start; see M2-observer-workspace-2026-10-23.md.
	} else if kind == "owner" {
		c = exec.Command("/usr/local/libexec/aervium-schema-role-owner-v1", peer, strconv.FormatInt(deadline.UnixNano(), 10)) // #nosec G204 G702 -- fixed binary, exact peer enum and positive original <=5s decimal deadline; separate argv/no shell. Native source/root/route and exact Cmd rechecked before Start; see M2-observer-workspace-2026-10-23.md.
	} else {
		c = exec.Command("/usr/local/libexec/aervium-schema-role-observer-v1", peer, strconv.FormatInt(deadline.UnixNano(), 10)) // #nosec G204 G702 -- fixed binary, exact peer enum and positive original <=5s decimal deadline; separate argv/no shell. Native source/root/route and exact Cmd rechecked before Start; see M2-observer-workspace-2026-10-23.md.
	}
	c.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}
	c.Dir = "/"
	return c, nil
}

func newRootProcess(ctx context.Context, kind, peer string, ops rootProcessOps) (*rootProcess, error) {
	return newRootProcessProfile(ctx, kind, peer, ops, false)
}
func newFullRootProcess(ctx context.Context, kind, peer string, ops rootProcessOps) (*rootProcess, error) {
	return newRootProcessProfile(ctx, kind, peer, ops, true)
}
func newRootProcessProfile(ctx context.Context, kind, peer string, ops rootProcessOps, full bool) (*rootProcess, error) {
	if !liveContext(ctx) || (kind != "owner" && kind != "observer" && kind != "server") || (kind != "server" && peer != "runtime" && peer != "migrator") || kind == "server" && peer != "" || ops.guard == nil || ops.validate == nil || ops.h.command == nil || ops.h.pipe == nil || ops.h.start == nil || ops.h.wait == nil || ops.h.kill == nil || ops.h.close == nil || ops.h.read == nil || kind != "server" && ops.route == nil || kind == "server" && (ops.route != nil || ops.stop == nil) {
		return nil, errClient
	}
	d, _ := ctx.Deadline()
	budget := 5 * time.Second
	if kind == "server" {
		budget = 30 * time.Second
	}
	if time.Until(d) > budget {
		return nil, errClient
	}
	work, cancel := context.WithCancel(ctx)
	s := &rootProcessState{ctx: work, cancel: cancel, ops: ops, kind: kind, peer: peer, full: full, stdoutHash: sha256.New(), stderrHash: sha256.New(), startDone: make(chan struct{}), waitDone: make(chan struct{}), outDone: make(chan struct{}), errDone: make(chan struct{}), wallDone: make(chan struct{})}
	s.data = make([]byte, 1536)
	if full && kind == "owner" {
		s.data = make([]byte, fullCandidateBytes)
	}
	rootProcessRoots.Lock()
	if len(rootProcessRoots.held) >= 3 {
		rootProcessRoots.Unlock()
		cancel()
		return nil, errCleanup
	}
	rootProcessRoots.held[s] = struct{}{}
	rootProcessRoots.Unlock()
	p := &rootProcess{state: s}
	s.stopWall = context.AfterFunc(work, func() { defer close(s.wallDone); s.interrupt() })
	fail := func() (*rootProcess, error) {
		s.fail()
		close(s.startDone)
		close(s.waitDone)
		close(s.outDone)
		close(s.errDone)
		_ = p.join()
		return p, errCleanup
	}
	if !s.guard() {
		return fail()
	}
	if ops.route != nil {
		r, e := ops.route(work)
		s.mu.Lock()
		s.route = r
		s.mu.Unlock()
		if e != nil || r == nil || r.childFile() == nil || !s.live() {
			return fail()
		}
	}
	cmd, e := ops.h.command()
	if e != nil || cmd == nil || cmd.Process != nil || cmd.Stdin != nil || cmd.Stdout != nil || cmd.Stderr != nil || cmd.Cancel != nil || cmd.WaitDelay != 0 || !ops.validate(cmd, s.route) || !s.guard() {
		return fail()
	}
	for i := 0; i < 3; i++ {
		if !s.live() {
			return fail()
		}
		r, w, e := ops.h.pipe()
		s.mu.Lock()
		if r != nil {
			s.ends[2*i] = &endpoint{file: r, close: ops.h.close}
		}
		if w != nil {
			s.ends[2*i+1] = &endpoint{file: w, close: ops.h.close}
		}
		s.mu.Unlock()
		if e != nil || r == nil || w == nil {
			return fail()
		}
	}
	for _, i := range []int{1, 2, 4} {
		if s.ends[i].file.SetDeadline(d) != nil {
			return fail()
		}
	}
	cmd.Stdin = s.ends[0].file
	cmd.Stdout = s.ends[3].file
	cmd.Stderr = s.ends[5].file
	if !s.guard() {
		return fail()
	}
	go s.pump(false)
	go s.pump(true)
	go s.launch(cmd)
	return p, nil
}
func (s *rootProcessState) live() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.failed && liveContext(s.ctx)
}
func (s *rootProcessState) fail()       { s.mu.Lock(); s.failed = true; s.mu.Unlock(); s.cancel() }
func (s *rootProcessState) guard() bool { return s.live() && s.ops.guard(s.ctx) == nil && s.live() }
func (s *rootProcessState) markUncertain() {
	s.mu.Lock()
	s.uncertain = true
	s.failed = true
	s.mu.Unlock()
	s.cancel()
}
func (s *rootProcessState) interrupt() {
	s.mu.Lock()
	s.failed = true
	p, reaped := s.process, s.waitReturned
	ends := s.ends
	s.mu.Unlock()
	for _, i := range []int{1, 2, 4} {
		if ends[i] != nil && !ends[i].closed.Load() {
			_ = ends[i].file.SetDeadline(time.Now())
		}
	}
	if p != nil && !reaped {
		s.killOnce.Do(func() {
			if s.ops.h.kill(p) != nil {
				s.markUncertain()
			}
		})
	}
	if ends[1] != nil && ends[1].finish() != nil {
		s.markUncertain()
	}
}
func (s *rootProcessState) launch(cmd *exec.Cmd) {
	var startErr error
	if !s.guard() || cmd.Process != nil || cmd.Stdin != s.ends[0].file || cmd.Stdout != s.ends[3].file || cmd.Stderr != s.ends[5].file || cmd.Cancel != nil || cmd.WaitDelay != 0 || !s.ops.validate(cmd, s.route) {
		startErr = errClient
	} else {
		startErr = s.ops.h.start(cmd)
	}
	s.mu.Lock()
	s.process = cmd.Process
	s.startReturned = true
	p := s.process
	r := s.route
	s.mu.Unlock()
	if p == nil && startErr == nil {
		s.markUncertain()
	}
	// Start outcome precedes original child-copy closure on both success/failure.
	if r != nil && r.handed() != nil {
		s.markUncertain()
	}
	if p != nil {
		go func() {
			ok, e := s.ops.h.wait(cmd)
			s.mu.Lock()
			s.waitReturned = true
			s.waitReaped = cmd.ProcessState != nil
			s.waitOK = ok && e == nil && s.waitReaped
			unexpected := s.kind == "server" && !s.stopRequested
			s.mu.Unlock()
			if !ok || e != nil || unexpected {
				s.fail()
			}
			close(s.waitDone)
		}()
	} else {
		close(s.waitDone)
	}
	for _, i := range []int{0, 3, 5, 1} {
		if s.ends[i].finish() != nil {
			s.markUncertain()
		}
	}
	if startErr != nil || p == nil || !s.guard() {
		s.fail()
	} else if r != nil {
		endpoint, e := r.bind(s.ctx, p)
		if e == nil && endpoint != nil && s.full {
			endpoint.mu.Lock()
			if endpoint.counts != [2]int{} || endpoint.bytes != [2]int{} || endpoint.readEOF || endpoint.writeEOF {
				e = errClient
			} else {
				endpoint.full = true
			}
			endpoint.mu.Unlock()
		}
		s.mu.Lock()
		s.packet = endpoint
		s.mu.Unlock()
		if e != nil || !s.guard() {
			s.fail()
		}
	}
	if !s.live() {
		s.interrupt()
	}
	close(s.startDone)
}
func (s *rootProcessState) pump(stderr bool) {
	done, index := s.outDone, 2
	if stderr {
		done, index = s.errDone, 4
	}
	defer close(done)
	var scratch [512]byte
	for {
		s.mu.Lock()
		remaining := 0
		if s.kind == "server" {
			remaining = 131072 - s.diagnosticBytes
		} else if !stderr {
			remaining = s.candidateCap() - s.used
			if s.kind == "observer" {
				remaining = 1536 - s.used
			}
		}
		s.mu.Unlock()
		count := min(len(scratch), remaining)
		if count == 0 {
			count = 1
		}
		n, e := s.ops.h.read(s.ends[index].file, scratch[:count])
		if n < 0 || n > count || n == 0 && e == nil || e != nil && e != io.EOF {
			s.fail()
			return
		}
		s.mu.Lock()
		overflow := false
		if s.kind == "server" {
			if n > 131072-s.diagnosticBytes {
				overflow = true
			} else {
				s.diagnosticBytes += n
				h := s.stdoutHash
				if stderr {
					h = s.stderrHash
				}
				_, _ = h.Write(scratch[:n])
			}
		} else if stderr {
			overflow = n != 0
		} else {
			cap := s.candidateCap()
			if s.kind == "observer" {
				cap = 1536
			}
			if n > cap-s.used {
				overflow = true
			} else {
				copy(s.data[s.used:], scratch[:n])
				s.used += n
			}
		}
		if e == io.EOF && !overflow {
			if stderr {
				s.stderrEOF = true
			} else {
				s.stdoutEOF = true
			}
		}
		s.mu.Unlock()
		if overflow {
			s.fail()
			return
		}
		if e == io.EOF {
			return
		}
	}
}

func (p *rootProcess) started() error {
	if p == nil || p.state == nil {
		return errClient
	}
	s := p.state
	<-s.startDone
	s.mu.Lock()
	ok := s.startReturned && s.process != nil && !s.failed
	s.mu.Unlock()
	if !ok || !s.guard() {
		s.fail()
		return errClient
	}
	return nil
}
func (p *rootProcess) stopServer() error {
	if p == nil || p.state == nil || p.state.kind != "server" {
		return errClient
	}
	s := p.state
	if p.started() != nil {
		return errClient
	}
	s.stopOnce.Do(func() {
		s.mu.Lock()
		process := s.process
		live := !s.waitReturned
		s.stopRequested = true
		s.mu.Unlock()
		if !live || !s.guard() || s.ops.stop(process) != nil {
			s.fail()
		}
	})
	if !s.live() {
		return errClient
	}
	return nil
}
func (p *rootProcess) join() error {
	if p == nil || p.state == nil {
		return errClient
	}
	s := p.state
	s.joinOnce.Do(func() {
		<-s.startDone
		<-s.waitDone
		<-s.outDone
		<-s.errDone
		if s.stopWall() {
			close(s.wallDone)
		}
		<-s.wallDone
		for _, e := range s.ends {
			if e.finish() != nil {
				s.markUncertain()
			}
		}
		if s.route != nil && s.route.close() != nil {
			s.markUncertain()
		}
		s.mu.Lock()
		if s.process != nil && (!s.waitReaped || !s.stdoutEOF || !s.stderrEOF) {
			s.uncertain = true
		}
		ok := s.startReturned && s.process != nil && s.waitReturned && s.waitOK && s.stdoutEOF && s.stderrEOF && !s.failed && !s.uncertain && (s.kind != "server" || s.stopRequested)
		s.mu.Unlock()
		if ok {
			ok = s.guard() && s.validOutput()
		}
		if !ok {
			s.fail()
			s.joinErr = errCleanup
		} else {
			s.cancel()
		}
		s.mu.Lock()
		uncertain := s.uncertain
		s.mu.Unlock()
		// Natural reader/Wait/watch/route and every close returned. Preserve any
		// uncertainty; failure without uncertainty may release its own records.
		if !uncertain {
			rootProcessRoots.Lock()
			delete(rootProcessRoots.held, s)
			rootProcessRoots.Unlock()
		}
	})
	s.mu.Lock()
	failed := s.failed
	s.mu.Unlock()
	if failed {
		return errCleanup
	}
	return s.joinErr
}
func (s *rootProcessState) validOutput() bool {
	if s.kind == "server" {
		return true
	}
	b := s.data[:s.used]
	if s.kind == "observer" {
		o := &observerArrival{}
		_, e := o.Observe(b)
		return e == nil && o.EOF() == nil && o.Complete()
	}
	_, e := s.parseCandidate(b)
	return e == nil
}
func rootRoleCandidate(b []byte, peer string) (catalogroles.Result, error) {
	if len(b) < 1 || len(b) > 1005 || b[len(b)-1] != '\n' || peer != "runtime" && peer != "migrator" {
		return catalogroles.Result{}, errClient
	}
	var wrapper bytes.Buffer
	wrapper.WriteString("{\"kind\":\"candidate\",\"peer\":\"")
	wrapper.WriteString(peer)
	wrapper.WriteString("\",\"sha256\":\"")
	wrapper.WriteString(installedHash(b))
	wrapper.WriteString("\",\"slice\":")
	wrapper.Write(b[:len(b)-1])
	wrapper.WriteString("}\n")
	return parseInstalledCandidate(wrapper.Bytes(), peer)
}
func (p *rootProcess) candidate() (catalogroles.Result, error) {
	if p == nil || p.state == nil || p.state.kind != "owner" || p.join() != nil {
		return catalogroles.Result{}, errCleanup
	}
	s := p.state
	return s.parseCandidate(bytes.Clone(s.data[:s.used]))
}
func (p *rootProcess) diagnostics() (int, string, string, error) {
	if p == nil || p.state == nil || p.state.kind != "server" || p.join() != nil {
		return 0, "", "", errCleanup
	}
	s := p.state
	return s.diagnosticBytes, hex.EncodeToString(s.stdoutHash.Sum(nil)), hex.EncodeToString(s.stderrHash.Sum(nil)), nil
}

// Called only AFTER the original join callbacks return. It reports local
// retirement evidence; a detached PID or Wait alone never supplies it.
func (p *rootProcess) originalRetired() bool {
	if p == nil {
		return true
	}
	if p.state == nil {
		return false
	}
	s := p.state
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.uncertain && (s.process == nil || s.waitReturned && s.waitReaped && s.stdoutEOF && s.stderrEOF)
}
