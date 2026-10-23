// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package catalogprocess

import (
	"context"
	"os"
	"os/exec"
	"path"
	"reflect"
	"slices"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/gonz0w/aervium-core/internal/installerbinding"
	"github.com/gonz0w/aervium-core/internal/localidentity"
)

// One retained LC06 owner. All sources are registered before acquisition; the
// rootProcess owns original Start/stdio/Wait. No parsed PID constructs a handle.
type nativeFullPG struct {
	ctx                              context.Context
	sources                          *installedSources
	files                            []*installedSourceRecord
	aliases                          []fullPGAlias
	socketNodes                      []nativeSourceNode
	server                           *rootProcess
	process                          installerbinding.Process
	target                           installedTarget
	closed, uncertain                bool
	launchAttempted, targetAttempted bool
	closeErr                         error
}
type fullPGAlias struct {
	parent       int
	name, target string
	node         nativeSourceNode
}

var fullPGRoots = struct {
	sync.Mutex
	held map[*nativeFullPG]struct{}
}{held: make(map[*nativeFullPG]struct{})}

func newNativeFullPG(ctx context.Context, sources *installedSources) (*nativeFullPG, error) {
	if !liveContext(ctx) || sources == nil || sources.state == nil || !sources.state.full || sources.state.sealed || len(sources.state.records) != 16 || sources.guard() != nil {
		return nil, errInstalled
	}
	d, _ := ctx.Deadline()
	if time.Until(d) > 30*time.Second {
		return nil, errInstalled
	}
	for _, r := range sources.state.records {
		if _, ok := r.held.(*nativeInstalledSource); !ok {
			return nil, errInstalled
		}
	}
	p := &nativeFullPG{ctx: ctx, sources: sources}
	fullPGRoots.Lock()
	if len(fullPGRoots.held) != 0 {
		fullPGRoots.Unlock()
		return nil, errCleanup
	}
	fullPGRoots.held[p] = struct{}{}
	fullPGRoots.Unlock()
	for _, input := range fullPGInputs {
		var before syscall.Stat_t
		if !liveContext(ctx) || syscall.Lstat(input.path, &before) != nil || before.Mode&syscall.S_IFMT != syscall.S_IFREG || before.Uid != 0 || before.Gid != 0 || before.Flags != 0 || !fullPGMode(input.path, int64(before.Mode&07777)) {
			return p, errInstalled
		}
		policy := installedSourcePolicy{row: installedFile{path: input.path, kind: "content", uid: 0, gid: 0, mode: int64(before.Mode & 07777), bytes: input.bytes, links: 1, sha: input.sha}, cap: 33554432}
		h, e := openNativeInstalledSource(ctx, policy)
		if h != nil {
			p.files = append(p.files, &installedSourceRecord{held: h, policy: policy})
		}
		if h == nil || e != nil {
			return p, errInstalled
		}
		r := p.files[len(p.files)-1]
		r.before, e = h.observe()
		if e != nil || !installedSourceMatches(r.before, policy) {
			return p, errInstalled
		}
		if _, e = readInstalledRecord(func() bool { return liveContext(ctx) }, r, false, false); e != nil {
			return p, errInstalled
		}
		if input.requested != input.path {
			if e = p.holdAlias(input); e != nil {
				return p, e
			}
		}
	}
	if e := p.holdSocketDirectory(); e != nil {
		return p, e
	}
	// Refuse a stale/existing cluster or socket before Start. Never remove one.
	pgdata := sources.state.records[10].held.(*nativeInstalledSource)
	if len(pgdata.nodes) == 0 {
		return p, errInstalled
	}
	fd := pgdata.nodes[len(pgdata.nodes)-1].fd
	var st syscall.Stat_t
	if syscall.Fstatat(fd, "postmaster.pid", &st, sourceNoFollowStat) != syscall.ENOENT {
		return p, errInstalled
	}
	return p, p.guard(false)
}
func (p *nativeFullPG) holdAlias(input fullPGInput) error {
	h := p.files[len(p.files)-1].held.(*nativeInstalledSource)
	parent := h.nodes[len(h.nodes)-2].fd
	name := path.Base(input.requested)
	fd, e := sourceOpenAt(parent, name, observerSocketPathOnly, 0)
	if e != nil {
		return errInstalled
	}
	a := fullPGAlias{parent: parent, name: name, target: input.path, node: nativeSourceNode{fd: fd, owned: true, path: input.requested, name: name, leaf: true}}
	p.aliases = append(p.aliases, a)
	record := &p.aliases[len(p.aliases)-1]
	if e = p.observeAlias(record); e != nil {
		return e
	}
	return nil
}
func (p *nativeFullPG) observeAlias(a *fullPGAlias) error {
	var st, edge syscall.Stat_t
	if !liveContext(p.ctx) || !sourceFDCloseExec(a.node.fd) || syscall.Fstat(a.node.fd, &st) != nil || syscall.Fstatat(a.parent, a.name, &edge, sourceNoFollowStat) != nil || !sourceSameStat(st, edge, false) || st.Mode&syscall.S_IFMT != syscall.S_IFLNK || st.Uid != 0 || st.Gid != 0 || st.Flags != 0 || st.Nlink != 1 || st.Size < 1 || st.Size > 256 {
		return errInstalled
	}
	if a.node.stat.Ino != 0 && !sourceSameStat(st, a.node.stat, false) {
		return errInstalled
	}
	name, e := syscall.BytePtrFromString(a.name)
	if e != nil {
		return errInstalled
	}
	var b [257]byte
	// #nosec G103 -- fixed declared alias, held parent and bounded stack readlinkat output; no observed realpath/recursive resolution or retained pointer.
	n, _, errno := syscall.Syscall6(syscall.SYS_READLINKAT, uintptr(a.parent), uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), 0, 0)
	if errno != 0 || n < 1 || n > 256 || !fullPGAliasTarget(a.target, string(b[:n])) || int64(n) != st.Size {
		return errInstalled
	}
	a.node.stat = st
	return nil
}
func (p *nativeFullPG) inspectSocketNode(n *nativeSourceNode) bool {
	if !liveContext(p.ctx) || !sourceFDCloseExec(n.fd) || syscall.Fstat(n.fd, &n.stat) != nil || n.stat.Flags != 0 {
		return false
	}
	s := n.stat
	pg := p.sources.state.seed.identities[3]
	gid := p.sources.state.seed.socket
	profile := 0
	if n.leaf {
		flags, _, e := syscall.Syscall(syscall.SYS_FCNTL, uintptr(n.fd), syscall.F_GETFL, 0)
		if e != 0 || flags&observerSocketPathOnly == 0 || s.Mode&syscall.S_IFMT != syscall.S_IFSOCK || int64(s.Uid) != pg.uid || int64(s.Gid) != gid || s.Mode&07777 != 0770 {
			return false
		}
		profile = 6
	} else if n.path == observerSocketDirectory {
		if s.Mode&syscall.S_IFMT != syscall.S_IFDIR || int64(s.Uid) != pg.uid || int64(s.Gid) != gid || s.Mode&07777 != 0750 {
			return false
		}
		profile = 5
	} else if s.Mode&syscall.S_IFMT != syscall.S_IFDIR || s.Uid != 0 || s.Gid != 0 || s.Mode&07022 != 0 {
		return false
	}
	return sourceInspectFS(n, profile)
}
func (p *nativeFullPG) holdSocketDirectory() error {
	fd, e := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return errInstalled
	}
	p.socketNodes = append(p.socketNodes, nativeSourceNode{fd: fd, owned: true, path: "/"})
	if !p.inspectSocketNode(&p.socketNodes[0]) {
		return errInstalled
	}
	current := ""
	for _, name := range []string{"var", "run", "aervium-schema-fixture"} {
		parent := p.socketNodes[len(p.socketNodes)-1]
		var before syscall.Stat_t
		if !liveContext(p.ctx) || syscall.Fstatat(parent.fd, name, &before, sourceNoFollowStat) != nil {
			return errInstalled
		}
		fd, e = sourceOpenAt(parent.fd, name, syscall.O_RDONLY|syscall.O_DIRECTORY, 0)
		if e != nil {
			return errInstalled
		}
		current += "/" + name
		p.socketNodes = append(p.socketNodes, nativeSourceNode{fd: fd, owned: true, path: current, name: name})
		last := &p.socketNodes[len(p.socketNodes)-1]
		if !p.inspectSocketNode(last) || !sourceSameStat(before, last.stat, true) {
			return errInstalled
		}
	}
	parent := p.socketNodes[len(p.socketNodes)-1]
	var st syscall.Stat_t
	for _, name := range []string{".s.PGSQL.55434", ".s.PGSQL.55434.lock"} {
		if syscall.Fstatat(parent.fd, name, &st, sourceNoFollowStat) != syscall.ENOENT {
			return errInstalled
		}
	}
	return nil
}
func (p *nativeFullPG) socketGuard() error {
	for i, before := range p.socketNodes {
		after := nativeSourceNode{fd: before.fd, path: before.path, name: before.name, leaf: before.leaf}
		if !p.inspectSocketNode(&after) || !sourceSameStat(before.stat, after.stat, true) || !sourceSameFS(before.fs, after.fs) || before.acl != after.acl {
			return errInstalled
		}
		if i > 0 {
			var edge syscall.Stat_t
			e := syscall.Fstatat(p.socketNodes[i-1].fd, before.name, &edge, sourceNoFollowStat)
			stopped := false
			if before.leaf && p.server != nil {
				p.server.state.mu.Lock()
				stopped = p.server.state.stopRequested && p.server.state.waitReturned && p.server.state.waitReaped
				p.server.state.mu.Unlock()
			}
			if stopped {
				if e != syscall.ENOENT {
					return errInstalled
				}
			} else if e != nil || !sourceSameStat(edge, before.stat, true) {
				return errInstalled
			}
		}
	}
	return nil
}
func (p *nativeFullPG) guard(process bool) error {
	if p == nil || p.closed || !liveContext(p.ctx) || p.sources.guard() != nil {
		return errInstalled
	}
	root, e := localidentity.CaptureCredentials()
	if e != nil || !installedRootProfile(root) {
		return errInstalled
	}
	for _, r := range p.files {
		if _, e := readInstalledRecord(func() bool { return liveContext(p.ctx) }, r, false, false); e != nil {
			return errInstalled
		}
	}
	for i := range p.aliases {
		if p.observeAlias(&p.aliases[i]) != nil {
			return errInstalled
		}
	}
	if p.socketGuard() != nil {
		return errInstalled
	}
	if process {
		if p.server == nil || p.server.state == nil {
			return errInstalled
		}
		p.server.state.mu.Lock()
		original := p.server.state.process
		ended := p.server.state.waitReturned
		p.server.state.mu.Unlock()
		if original == nil || ended {
			return errInstalled
		}
		pg := p.sources.state.seed.identities[3]
		uid, gid, groups, valid := fullPGCredentials(pg)
		if !valid {
			return errInstalled
		}
		observed, e := installerbinding.ObserveOwnedPostmaster(p.ctx, original, uid, gid, groups)
		image, pe := childKernelPath(int64(original.Pid))
		if e != nil || pe != nil || image != "/usr/local/bin/postgres" || p.process != (installerbinding.Process{}) && observed != p.process {
			return errInstalled
		}
		if p.process == (installerbinding.Process{}) {
			p.process = observed
		}
	}
	return nil
}
func (p *nativeFullPG) launch() (*rootProcess, error) {
	if p == nil || p.launchAttempted {
		return nil, errInstalled
	}
	p.launchAttempted = true
	if p.guard(false) != nil || p.server != nil {
		return nil, errInstalled
	}
	pg := p.sources.state.seed.identities[3]
	uid, gid, groups, valid := fullPGCredentials(pg)
	if !valid {
		return nil, errInstalled
	}
	credentials := func() *syscall.SysProcAttr {
		return &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: slices.Clone(groups), NoSetGroups: false}}
	}
	argv := []string{"/usr/local/bin/postgres", "-D", installedPGData}
	env := []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}
	ops := rootProcessOps{guard: func(work context.Context) error {
		if !liveContext(work) {
			return errInstalled
		}
		return p.guard(false)
	}, validate: func(c *exec.Cmd, r rootLaunchRoute) bool {
		return r == nil && c.Path == argv[0] && slices.Equal(c.Args, argv) && slices.Equal(c.Env, env) && c.Dir == "/" && len(c.ExtraFiles) == 0 && reflect.DeepEqual(c.SysProcAttr, credentials())
	}, stop: func(original *os.Process) error {
		if p.guard(true) != nil {
			return errInstalled
		}
		return original.Signal(syscall.SIGINT)
	}}
	ops.h = defaults(func() (*exec.Cmd, error) {
		c := exec.Command("/usr/local/bin/postgres", "-D", "/var/db/aervium-schema-fixture") // #nosec G204 -- fixed admitted LC06 executable/arguments, held source hashes, exact credentials/environment and no shell/override. Validated again before Start.
		c.Dir = "/"
		c.Env = slices.Clone(env)
		c.SysProcAttr = credentials()
		return c, nil
	})
	server, e := newFullRootProcess(p.ctx, "server", "", ops)
	p.server = server
	if e != nil {
		return server, e
	}
	if server.started() != nil || p.guard(true) != nil {
		return server, errInstalled
	}
	return server, nil
}

func (p *nativeFullPG) readySocket() error {
	if p.guard(true) != nil || len(p.socketNodes) != 4 {
		return errInstalled
	}
	parent := p.socketNodes[3]
	// Readiness observations only; never another Start, SQL opening or retry.
	for i := 0; i < 100; i++ {
		if !liveContext(p.ctx) {
			return errInstalled
		}
		p.server.state.mu.Lock()
		ended := p.server.state.waitReturned
		p.server.state.mu.Unlock()
		if ended {
			return errInstalled
		}
		var before syscall.Stat_t
		e := syscall.Fstatat(parent.fd, ".s.PGSQL.55434", &before, sourceNoFollowStat)
		if e == nil {
			fd, e := sourceOpenAt(parent.fd, ".s.PGSQL.55434", observerSocketPathOnly, 0)
			if e != nil {
				return errInstalled
			}
			p.socketNodes = append(p.socketNodes, nativeSourceNode{fd: fd, owned: true, path: installedSocket, name: ".s.PGSQL.55434", leaf: true})
			last := &p.socketNodes[4]
			if !p.inspectSocketNode(last) || !sourceSameStat(before, last.stat, true) {
				return errInstalled
			}
			return p.guard(true)
		}
		if e != syscall.ENOENT {
			return errInstalled
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-p.ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return errInstalled
		case <-timer.C:
		}
	}
	return errInstalled
}
func (p *nativeFullPG) targetBytes(fixture string) ([]byte, installedTarget, error) {
	if p == nil || p.targetAttempted {
		return nil, installedTarget{}, errInstalled
	}
	p.targetAttempted = true
	if p.readySocket() != nil {
		return nil, installedTarget{}, errInstalled
	}
	serverLease, e := freshID()
	if e != nil {
		return nil, installedTarget{}, e
	}
	socketLease, e := freshID()
	if e != nil {
		return nil, installedTarget{}, e
	}
	records := map[string]installedFile{}
	add := func(v installedFile) bool {
		if old, ok := records[v.path]; ok {
			return old == v
		}
		records[v.path] = v
		return true
	}
	for _, r := range append(slices.Clone(p.sources.state.records), p.files...) {
		h := r.held.(*nativeInstalledSource)
		for _, n := range h.nodes[:len(h.nodes)-1] {
			v, e := fullPGNodeRecord(n, "directory")
			if e != nil || !add(v) {
				return nil, installedTarget{}, errInstalled
			}
		}
		row := r.before
		row.sha = r.policy.row.sha
		if !add(row) {
			return nil, installedTarget{}, errInstalled
		}
	}
	for _, n := range p.socketNodes {
		kind := "directory"
		if n.leaf {
			kind = "socket"
		}
		row, e := fullPGNodeRecord(n, kind)
		if e != nil || !add(row) {
			return nil, installedTarget{}, errInstalled
		}
	}
	for _, a := range p.aliases {
		row, e := fullPGNodeRecord(a.node, "metadata")
		if e != nil || !add(row) {
			return nil, installedTarget{}, errInstalled
		}
	}
	rows := make([]installedFile, 0, len(records))
	for _, v := range records {
		rows = append(rows, v)
	}
	node := p.socketNodes[4]
	sr, e := fullPGNodeRecord(node, "socket")
	if e != nil {
		return nil, installedTarget{}, errInstalled
	}
	socket := installedSocketRecord{path: installedSocket, device: sr.device, inode: sr.inode, uid: sr.uid, gid: sr.gid, mode: 0770}
	b, target, e := fullTargetBytes(p.sources.state.bundle, p.sources.state.seed, fixture, serverLease, socketLease, p.process, socket, rows)
	if e != nil || p.guard(true) != nil {
		return nil, installedTarget{}, errInstalled
	}
	p.target = target
	return b, target, nil
}
func fullPGNodeRecord(n nativeSourceNode, kind string) (installedFile, error) {
	s := n.stat
	if uint64(s.Dev) > 9223372036854775807 || s.Ino > 9223372036854775807 || uint64(s.Nlink) > 9223372036854775807 {
		return installedFile{}, errInstalled
	}
	v := installedFile{path: n.path, kind: kind, device: int64(s.Dev), inode: int64(s.Ino), uid: int64(s.Uid), gid: int64(s.Gid), mode: int64(s.Mode & 07777), flags: int64(s.Flags)}
	if kind == "metadata" {
		v.bytes = s.Size
		v.links = int64(s.Nlink)
	}
	return v, nil
}
func (p *nativeFullPG) close() error {
	if p == nil {
		return nil
	}
	if p.closed || p.uncertain {
		return p.closeErr
	}
	if !p.server.originalRetired() {
		p.uncertain = true
		p.closeErr = errCleanup
		return p.closeErr
	}
	if p.server != nil && len(p.socketNodes) >= 4 {
		var st syscall.Stat_t
		for _, name := range []string{".s.PGSQL.55434", ".s.PGSQL.55434.lock"} {
			if syscall.Fstatat(p.socketNodes[3].fd, name, &st, sourceNoFollowStat) != syscall.ENOENT {
				p.uncertain = true
				p.closeErr = errCleanup
				return p.closeErr
			}
		}
	}
	p.closed = true
	for i := len(p.aliases) - 1; i >= 0; i-- {
		a := &p.aliases[i]
		if a.node.owned {
			a.node.owned = false
			if syscall.Close(a.node.fd) != nil {
				p.closeErr = errCleanup
			}
		}
	}
	for i := len(p.socketNodes) - 1; i >= 0; i-- {
		n := &p.socketNodes[i]
		if n.owned {
			n.owned = false
			if syscall.Close(n.fd) != nil {
				p.closeErr = errCleanup
			}
		}
	}
	for i := len(p.files) - 1; i >= 0; i-- {
		if p.files[i].held.close() != nil {
			p.closeErr = errCleanup
		}
	}
	if p.closeErr == nil && !p.uncertain {
		fullPGRoots.Lock()
		delete(fullPGRoots.held, p)
		fullPGRoots.Unlock()
	}
	return p.closeErr
}
