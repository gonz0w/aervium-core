// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/localidentity"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

type nativeAuditExportFiles struct {
	mu                                                  sync.Mutex
	owner                                               *identityOwnerState
	storage                                             *nativeHeldStorageSources
	parent, leaf                                        opened
	hasParent                                           bool
	file                                                *os.File
	reader                                              *os.File
	read                                                opened
	readerCloseTried                                    bool
	ready                                               bool
	digest                                              [32]byte
	name                                                string
	size                                                int64
	attempted, closed, fileCloseTried, parentCloseTried bool
	closeErr                                            error
}

func (*nativeAuditExportFiles) String() string     { return "[retained durable export files redacted]" }
func (v *nativeAuditExportFiles) GoString() string { return v.String() }

// Effect-free, bound to the SAME admitted writer and export directory anchor.
func newAuditExportFiles(s *identityOwnerState) auditExportFiles {
	p := &nativeAuditExportFiles{owner: s}
	if s != nil {
		p.storage, _ = s.storage.(*nativeHeldStorageSources)
	}
	return p
}
func (p *nativeAuditExportFiles) guard(ctx context.Context) bool {
	s := p.owner
	if p.closed || p.closeErr != nil || p.storage == nil || s == nil || s.role != identityWriter || s.lifetime == nil || s.lifetime.state == nil || ctx != s.lifetime.state.ctx || !privateLive(ctx) {
		return false
	}
	current, e := localidentity.CaptureCredentials()
	if e != nil || !samePrivateCredentials(s.initial, current) || !privateLive(ctx) || s.controls == nil || s.controls.revalidate() != nil || !privateLive(ctx) || s.sources == nil || s.sources.Revalidate() != nil || !privateLive(ctx) || !p.storage.locked || !p.storage.storageGuard() || !privateLive(ctx) {
		return false
	}
	current, e = localidentity.CaptureCredentials()
	return e == nil && samePrivateCredentials(s.initial, current) && privateLive(ctx)
}
func (p *nativeAuditExportFiles) parentGuard(ctx context.Context) bool {
	if !p.guard(ctx) || !p.hasParent || !storageFDFlags(p.parent.fd, false) {
		return false
	}
	nodes := p.storage.anchors[6].nodes
	if len(nodes) < 2 {
		return false
	}
	before := nodes[len(nodes)-1]
	after := opened{fd: p.parent.fd}
	return inspect(&after, p.owner.initial.RealUID, false, true) && sameStorageDirectory(after.stat, before.stat) && sameFS(after.fs, before.fs) && sameACL(after.acl, before.acl) && p.guard(ctx)
}
func (p *nativeAuditExportFiles) inspectLeaf(expectedSize int64, written bool) bool {
	if p.file == nil || !installerPublishWriterFlags(p.leaf.fd) {
		return false
	}
	flags, _, e := syscall.Syscall(syscall.SYS_FCNTL, uintptr(p.leaf.fd), syscall.F_GETFL, 0)
	if e != 0 || flags&syscall.O_APPEND != 0 {
		return false
	}
	a := opened{fd: p.leaf.fd}
	if syscall.Fstat(a.fd, &a.stat) != nil {
		return false
	}
	s := a.stat
	if s.Mode&syscall.S_IFMT != syscall.S_IFREG || s.Uid != p.owner.initial.RealUID || s.Gid != p.owner.initial.RealGID || s.Mode&07777 != 0600 || s.Nlink != 1 || s.Size != expectedSize || expectedSize < 0 || expectedSize > statecontrol.MaxExportBytes || !inspectFS(&a, func(a nativeACL) bool { return aclSafe(a, true) }) {
		return false
	}
	if p.leaf.stat.Ino != 0 && (!sameStorageDirectory(p.leaf.stat, a.stat) || !sameFS(p.leaf.fs, a.fs) || !sameACL(p.leaf.acl, a.acl)) {
		return false
	}
	if p.leaf.stat.Ino != 0 && !written && !sameControlStat(p.leaf.stat, a.stat) {
		return false
	}
	p.leaf = a
	var edge syscall.Stat_t
	return syscall.Fstatat(p.parent.fd, p.name, &edge, noFollowStat) == nil && sameControlStat(edge, p.leaf.stat)
}
func (p *nativeAuditExportFiles) publish(ctx context.Context, b statecontrol.ExportBatch) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.storage == nil {
		return errIdentityOwner
	}
	p.storage.operation.Lock()
	defer p.storage.operation.Unlock()
	if p.attempted || b.Validate() != nil || len(b.Rows) < 1 || !p.guard(ctx) {
		return errIdentityOwner
	}
	p.attempted = true
	// Read only public original configuration to bind the selected anchor string;
	// the retained vnode and every edge are independently rechecked below.
	controls, ok := p.owner.controls.(*nativeHeldControlSources)
	if !ok {
		return errIdentityOwner
	}
	controls.operation.Lock()
	path := controls.values.Paths.ExportDir
	controls.operation.Unlock()
	nodes := p.storage.anchors[6].nodes
	parts, ok := components(path)
	if !ok || len(nodes) < 2 || len(parts) != len(nodes)-1 {
		return errIdentityOwner
	}
	for i, name := range parts {
		if nodes[i+1].name != name {
			return errIdentityOwner
		}
	}
	if !p.guard(ctx) {
		return errIdentityOwner
	}
	original := nodes[len(nodes)-1]
	fd, e := installerPublishOpenAt(original.fd, ".", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if e != nil {
		return errIdentityOwner
	}
	p.parent = opened{fd: fd}
	p.hasParent = true
	if !p.parentGuard(ctx) {
		return errIdentityOwner
	}
	var suffix [16]byte
	if !p.guard(ctx) {
		return errIdentityOwner
	}
	if _, e = rand.Read(suffix[:]); e != nil || !p.guard(ctx) {
		return errIdentityOwner
	}
	p.name, e = auditExportName(b, suffix)
	if e != nil {
		return e
	}
	body := make([]byte, 0, statecontrol.MaxExportBytes)
	for _, row := range b.Rows {
		body = append(body, row.Canonical...)
	}
	if writeAuditBatch(ctx, p, body) != nil {
		return errIdentityLifetimeShutdown
	}
	return p.retain(ctx, body)
}
func (p *nativeAuditExportFiles) establish(ctx context.Context) error {
	if p.file != nil || !p.parentGuard(ctx) {
		return errIdentityOwner
	}
	fd, e := installerPublishOpenAt(p.parent.fd, p.name, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0600)
	if e != nil {
		return errIdentityOwner
	}
	p.leaf = opened{fd: fd}
	p.file = os.NewFile(uintptr(fd), "audit-export")
	if p.file == nil {
		p.closeErr = errIdentityLifetimeShutdown
		retainIdentityShutdown(p)
		return p.closeErr
	}
	if !p.parentGuard(ctx) || syscall.Fchown(fd, int(p.owner.initial.RealUID), int(p.owner.initial.RealGID)) != nil || !p.parentGuard(ctx) || syscall.Fchmod(fd, 0600) != nil || !p.parentGuard(ctx) || !p.inspectLeaf(0, false) || !p.parentGuard(ctx) {
		return errIdentityOwner
	}
	return nil
}
func (p *nativeAuditExportFiles) write(ctx context.Context, b []byte) (int, error) {
	if !p.parentGuard(ctx) || !p.inspectLeaf(0, false) || !p.guard(ctx) {
		return 0, errIdentityOwner
	}
	n, e := p.file.Write(b)
	if e != nil || n != len(b) || !p.guard(ctx) {
		return n, errIdentityOwner
	}
	p.size = int64(n)
	if !p.inspectLeaf(p.size, true) || !p.parentGuard(ctx) {
		return n, errIdentityOwner
	}
	return n, nil
}
func (p *nativeAuditExportFiles) syncFile(ctx context.Context) error {
	if !p.parentGuard(ctx) || !p.inspectLeaf(p.size, false) || !p.guard(ctx) || p.file.Sync() != nil || !p.parentGuard(ctx) || !p.inspectLeaf(p.size, false) {
		return errIdentityOwner
	}
	return nil
}
func (p *nativeAuditExportFiles) syncParent(ctx context.Context) error {
	if !p.parentGuard(ctx) || !p.inspectLeaf(p.size, false) || !p.guard(ctx) || syscall.Fsync(p.parent.fd) != nil || !p.parentGuard(ctx) || !p.inspectLeaf(p.size, false) {
		return errIdentityOwner
	}
	return nil
}
func (p *nativeAuditExportFiles) closeFile(ctx context.Context) error {
	if p.file == nil || p.fileCloseTried || !p.parentGuard(ctx) || !p.inspectLeaf(p.size, false) || !p.guard(ctx) {
		return errIdentityOwner
	}
	p.fileCloseTried = true
	if p.file.Close() != nil {
		p.closeErr = errIdentityLifetimeShutdown
		retainIdentityShutdown(p)
		return p.closeErr
	}
	p.file = nil
	if !p.parentGuard(ctx) {
		return errIdentityOwner
	}
	return nil
}
func (p *nativeAuditExportFiles) retain(ctx context.Context, body []byte) error {
	if p.reader != nil || p.file != nil || !p.parentGuard(ctx) {
		return errIdentityOwner
	}
	fd, e := openAt(p.parent.fd, p.name, false)
	if e != nil {
		return errIdentityOwner
	}
	p.read = opened{fd: fd}
	p.reader = os.NewFile(uintptr(fd), "audit-export-retained")
	if p.reader == nil {
		p.closeErr = errIdentityLifetimeShutdown
		retainIdentityShutdown(p)
		return p.closeErr
	}
	p.digest = sha256.Sum256(body)
	p.ready = true
	if !p.readGuard(ctx) {
		p.ready = false
		return errIdentityOwner
	}
	return nil
}
func (p *nativeAuditExportFiles) readNode(ctx context.Context) bool {
	if !p.ready || p.reader == nil || !p.parentGuard(ctx) || !storageFDFlags(p.read.fd, false) {
		return false
	}
	a := opened{fd: p.read.fd}
	if syscall.Fstat(a.fd, &a.stat) != nil || !sameControlStat(a.stat, p.leaf.stat) || !inspectFS(&a, func(a nativeACL) bool { return aclSafe(a, true) }) || !sameFS(a.fs, p.leaf.fs) || !sameACL(a.acl, p.leaf.acl) || !p.guard(ctx) {
		return false
	}
	var edge syscall.Stat_t
	return syscall.Fstatat(p.parent.fd, p.name, &edge, noFollowStat) == nil && sameControlStat(edge, p.leaf.stat) && p.guard(ctx)
}
func (p *nativeAuditExportFiles) readGuard(ctx context.Context) bool {
	if !p.readNode(ctx) {
		return false
	}
	b := make([]byte, statecontrol.MaxExportBytes+1)
	defer clear(b)
	if !p.guard(ctx) {
		return false
	}
	n, e := p.reader.ReadAt(b, 0)
	return e == io.EOF && int64(n) == p.size && sha256.Sum256(b[:n]) == p.digest && p.readNode(ctx)
}
func (p *nativeAuditExportFiles) revalidate(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.storage == nil {
		return errIdentityOwner
	}
	p.storage.operation.Lock()
	defer p.storage.operation.Unlock()
	if !p.readGuard(ctx) {
		return errIdentityOwner
	}
	return nil
}
func (p *nativeAuditExportFiles) close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return p.closeErr
	}
	p.closed = true
	p.ready = false
	if p.closeErr != nil {
		retainIdentityShutdown(p)
		return p.closeErr
	}
	if p.file != nil && !p.fileCloseTried {
		p.fileCloseTried = true
		if p.file.Close() != nil {
			p.closeErr = errIdentityLifetimeShutdown
			retainIdentityShutdown(p)
			return p.closeErr
		}
		p.file = nil
	}
	if p.reader != nil && !p.readerCloseTried {
		p.readerCloseTried = true
		if p.reader.Close() != nil {
			p.closeErr = errIdentityLifetimeShutdown
			retainIdentityShutdown(p)
			return p.closeErr
		}
		p.reader = nil
	}
	if p.hasParent && !p.parentCloseTried {
		p.parentCloseTried = true
		if syscall.Close(p.parent.fd) != nil {
			p.closeErr = errIdentityLifetimeShutdown
			retainIdentityShutdown(p)
			return p.closeErr
		}
		p.hasParent = false
	}
	p.owner = nil
	p.storage = nil
	return nil
}

func (p *nativeDatabaseChild) export(ctx context.Context, q databaseworker.ExportRequest) (databaseworker.ExportResult, statecontrol.ExportBatch, error) {
	empty := statecontrol.ExportBatch{}
	if !p.ready || p.joined || p.uncertain || ctx != p.ctx || p.sources == nil {
		return databaseworker.ExportResult{}, empty, errIdentityOwner
	}
	d, e := databaseAttemptDeadline(ctx, time.Now())
	if e != nil {
		return databaseworker.ExportResult{}, empty, e
	}
	p.attemptDeadline = d
	failure := func() (databaseworker.ExportResult, statecontrol.ExportBatch, error) {
		p.uncertain = true
		return databaseworker.ExportResult{}, empty, errIdentityLifetimeShutdown
	}
	if p.sources.revalidate() != nil || p.noPrefetch() != nil || p.deadlines(ctx) != nil || !databaseAttemptLive(ctx, d, time.Now()) {
		return failure()
	}
	next, ok := reserveDatabaseTransaction(p.checks)
	if !ok {
		return failure()
	}
	p.checks = next
	if databaseworker.WriteExportRequest(p.pipes[1].file, q) != nil {
		return failure()
	}
	r, e := databaseworker.ReadExportResult(p.pipes[2].file, q.Action)
	if e != nil {
		return failure()
	}
	b := empty
	if r.Code == databaseworker.ExportCommitted && q.Action == databaseworker.CaptureExport {
		b, e = databaseworker.ReadExportBatch(p.pipes[2].file)
		if e != nil {
			return failure()
		}
	}
	guard, e := databaseworker.ReadResponse(p.pipes[2].file)
	if e != nil || guard != databaseworker.Checked || !databaseAttemptLive(ctx, d, time.Now()) || p.sources.revalidate() != nil || p.noPrefetch() != nil || !databaseAttemptLive(ctx, d, time.Now()) {
		return failure()
	}
	if r.Code == databaseworker.ExportUnknown || r.Code == databaseworker.ExportCleanup || r.Code == databaseworker.ExportUnusable {
		p.uncertain = true
	}
	return r, b, nil
}
