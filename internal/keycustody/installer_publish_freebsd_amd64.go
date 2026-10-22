// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"crypto/sha256"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
	"github.com/gonz0w/aervium-core/internal/localidentity"
	"github.com/gonz0w/aervium-core/internal/secretformat"
)

type installerPublishedFile struct {
	parent           opened
	hasParent        bool
	name             string
	writer           *os.File
	writerCloseTried bool
	reader           *os.File
	readerCloseTried bool
	leaf             opened
	digest           [32]byte
	ready            bool
}

type nativeInstallerPublishFiles struct {
	mu                                   sync.Mutex
	storage                              *nativeHeldStorageSources
	values                               durableconfig.Values
	initial                              localidentity.Credentials
	uid, gid                             uint32
	artifacts                            [2]installerPublishedFile
	started, preflighted, failed, closed bool
	closeErr                             error
}

// Effect-free; type assertion binds this holder to the original fixed target
// holder. No path walk, supplied descriptor or replacement lock is accepted.
func newInstallerPublishFiles(storage heldStorageSources, c *durableconfig.Config, initial localidentity.Credentials, uid, gid uint32) installerPublishFiles {
	h, _ := storage.(*nativeHeldStorageSources)
	v, e := installerPublishValues(c, uid, gid)
	initial.Groups = slices.Clone(initial.Groups)
	return &nativeInstallerPublishFiles{storage: h, values: v, initial: initial, uid: uid, gid: gid, failed: !installerRoot(initial, initial) || e != nil || h == nil || uid > 2147483647 || gid > 2147483647}
}

func (p *nativeInstallerPublishFiles) guard(ctx context.Context) bool {
	if p.closed || p.failed || !helperLive(ctx) || p.storage == nil || !p.storage.locked {
		return false
	}
	current, e := localidentity.CaptureCredentials()
	if e != nil || !installerRoot(p.initial, current) || !helperLive(ctx) || !p.storage.storageGuard() || !helperLive(ctx) {
		return false
	}
	current, e = localidentity.CaptureCredentials()
	return e == nil && installerRoot(p.initial, current) && helperLive(ctx)
}

func (p *nativeInstallerPublishFiles) preflight(ctx context.Context) (result error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.storage == nil {
		return errInstallerPublish
	}
	p.storage.operation.Lock()
	defer p.storage.operation.Unlock()
	defer func() {
		if result != nil {
			p.failed = true
		}
	}()
	if p.started || !p.guard(ctx) {
		return errInstallerPublish
	}
	p.started = true
	parents := [2]string{p.values.Paths.KeyFile[:strings.LastIndexByte(p.values.Paths.KeyFile, '/')], p.values.Paths.ProfileDir}
	names := [2]string{p.values.Paths.KeyFile[strings.LastIndexByte(p.values.Paths.KeyFile, '/')+1:], "bootstrap-v1.json"}
	indexes := [2]int{2, 7}
	for i := range p.artifacts {
		anchor := &p.storage.anchors[indexes[i]]
		if len(anchor.nodes) < 2 || !p.guard(ctx) {
			return errInstallerPublish
		}
		parts, ok := components(parents[i])
		if !ok || len(parts) != len(anchor.nodes)-1 {
			return errInstallerPublish
		}
		for j, name := range parts {
			if anchor.nodes[j+1].name != name {
				return errInstallerPublish
			}
		}
		original := anchor.nodes[len(anchor.nodes)-1]
		// O_PATH descriptors cannot fsync. Open a readable handle to the SAME held
		// vnode via the fixed '.' component, then compare identity/security/FS/ACL.
		fd, e := installerPublishOpenAt(original.fd, ".", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
		if e != nil {
			return errInstallerPublish
		}
		a := &p.artifacts[i]
		a.parent = opened{fd: fd}
		a.hasParent = true
		a.name = names[i]
		if !p.parentGuard(ctx, i) || !sameStorageDirectory(original.stat, a.parent.stat) {
			return errInstallerPublish
		}
	}
	// BOTH absence checks precede the first exclusive creation. ENOENT alone is
	// admitted; symlinks, empty leaves, permission failures and unknowns refuse.
	for i := range p.artifacts {
		a := &p.artifacts[i]
		var st syscall.Stat_t
		if !p.guard(ctx) || syscall.Fstatat(a.parent.fd, a.name, &st, noFollowStat) != syscall.ENOENT || !p.parentGuard(ctx, i) {
			return errInstallerPublish
		}
	}
	p.preflighted = true
	return nil
}

func (p *nativeInstallerPublishFiles) parentGuard(ctx context.Context, i int) bool {
	if i < 0 || i >= len(p.artifacts) || !p.guard(ctx) {
		return false
	}
	a := &p.artifacts[i]
	if !a.hasParent || !storageFDFlags(a.parent.fd, false) {
		return false
	}
	observed := opened{fd: a.parent.fd}
	if !inspect(&observed, p.uid, false, true) {
		return false
	}
	original := p.storage.anchors[[2]int{2, 7}[i]].nodes
	expected := original[len(original)-1]
	if !sameStorageDirectory(observed.stat, expected.stat) || !sameFS(observed.fs, expected.fs) || !sameACL(observed.acl, expected.acl) {
		return false
	}
	a.parent = observed
	return p.guard(ctx)
}

func (p *nativeInstallerPublishFiles) create(ctx context.Context, kind installerArtifact, b []byte) (result error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.storage == nil {
		return errInstallerPublish
	}
	p.storage.operation.Lock()
	defer p.storage.operation.Unlock()
	defer func() {
		if result != nil {
			p.failed = true
		}
	}()
	if kind != installerKey && kind != installerProfile || !p.preflighted || !p.guard(ctx) || !installerCanonicalArtifact(kind, b) {
		return errInstallerPublish
	}
	i := int(kind)
	a := &p.artifacts[i]
	if a.writer != nil || a.reader != nil || a.ready || kind == installerProfile && !p.artifacts[0].ready || !p.parentGuard(ctx, i) {
		return errInstallerPublish
	}
	// Enter exactly once. No create retry, overwrite, rename or unlink exists.
	fd, e := installerPublishOpenAt(a.parent.fd, a.name, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0600)
	if e != nil {
		return errInstallerPublish
	}
	a.leaf = opened{fd: fd}
	a.writer = os.NewFile(uintptr(fd), "installer-artifact")
	if a.writer == nil {
		a.leaf = opened{fd: fd}
		p.closeErr = errIdentityLifetimeShutdown
		retainIdentityShutdown(p)
		return errIdentityLifetimeShutdown
	}
	return installerWriteAll(ctx, &nativeInstallerWriteAttempt{p: p, i: i}, b)
}

type nativeInstallerWriteAttempt struct {
	p *nativeInstallerPublishFiles
	i int
}

func (w *nativeInstallerWriteAttempt) establish(ctx context.Context) error {
	p, a := w.p, &w.p.artifacts[w.i]
	fd := int(a.writer.Fd())
	if !installerPublishWriterFlags(fd) {
		return errInstallerPublish
	}
	if !p.guard(ctx) || syscall.Fchown(fd, int(p.uid), int(p.gid)) != nil || !p.guard(ctx) || syscall.Fchmod(fd, 0600) != nil || !p.guard(ctx) || !p.inspectLeaf(&a.leaf, fd, 0) || !p.parentGuard(ctx, w.i) {
		return errInstallerPublish
	}
	return nil
}
func (w *nativeInstallerWriteAttempt) write(ctx context.Context, b []byte) error {
	p, a := w.p, &w.p.artifacts[w.i]
	if !p.parentGuard(ctx, w.i) {
		return errInstallerPublish
	}
	n, e := a.writer.Write(b)
	if e != nil || n != len(b) || !p.guard(ctx) || !p.inspectLeaf(&a.leaf, int(a.writer.Fd()), int64(len(b))) {
		return errInstallerPublish
	}
	return nil
}
func (w *nativeInstallerWriteAttempt) syncFile(ctx context.Context) error {
	p, a := w.p, &w.p.artifacts[w.i]
	if !p.parentGuard(ctx, w.i) || a.writer.Sync() != nil || !p.parentGuard(ctx, w.i) {
		return errInstallerPublish
	}
	return nil
}
func (w *nativeInstallerWriteAttempt) closeWriter(ctx context.Context) error {
	p, a := w.p, &w.p.artifacts[w.i]
	if !p.parentGuard(ctx, w.i) {
		return errInstallerPublish
	}
	a.writerCloseTried = true
	if a.writer.Close() != nil {
		p.closeErr = errIdentityLifetimeShutdown
		retainIdentityShutdown(p)
		return p.closeErr
	}
	a.writer = nil
	if !p.parentGuard(ctx, w.i) {
		return errInstallerPublish
	}
	return nil
}
func (w *nativeInstallerWriteAttempt) syncParent(ctx context.Context) error {
	p, a := w.p, &w.p.artifacts[w.i]
	if !p.parentGuard(ctx, w.i) || syscall.Fsync(a.parent.fd) != nil || !p.parentGuard(ctx, w.i) {
		return errInstallerPublish
	}
	return nil
}
func (w *nativeInstallerWriteAttempt) retain(ctx context.Context, b []byte) error {
	p, a := w.p, &w.p.artifacts[w.i]
	if !p.parentGuard(ctx, w.i) {
		return errInstallerPublish
	}
	fd, e := openAt(a.parent.fd, a.name, false)
	if e != nil {
		return errInstallerPublish
	}
	a.reader = os.NewFile(uintptr(fd), "installer-artifact")
	if a.reader == nil {
		a.leaf = opened{fd: fd}
		p.closeErr = errIdentityLifetimeShutdown
		retainIdentityShutdown(p)
		return p.closeErr
	}
	original := a.leaf
	if !p.guard(ctx) || !p.inspectLeaf(&a.leaf, fd, int64(len(b))) || !sameControlStat(original.stat, a.leaf.stat) || !sameFS(original.fs, a.leaf.fs) || !sameACL(original.acl, a.leaf.acl) {
		return errInstallerPublish
	}
	a.digest = sha256.Sum256(b)
	a.ready = true
	if !p.fileGuard(ctx, w.i) {
		return errInstallerPublish
	}
	return nil
}

func (p *nativeInstallerPublishFiles) inspectLeaf(o *opened, fd int, size int64) bool {
	*o = opened{fd: fd}
	if syscall.Fstat(fd, &o.stat) != nil {
		return false
	}
	s := o.stat
	return s.Mode&syscall.S_IFMT == syscall.S_IFREG && s.Uid == p.uid && s.Gid == p.gid && s.Mode&07777 == 0600 && s.Nlink == 1 && s.Size == size && size >= 0 && size <= secretformat.MaxKeyRingBytes && inspectFS(o, func(a nativeACL) bool { return aclSafe(a, true) })
}
func (p *nativeInstallerPublishFiles) fileGuard(ctx context.Context, i int) bool {
	a := &p.artifacts[i]
	if !a.ready || a.reader == nil || !p.parentGuard(ctx, i) || !storageFDFlags(int(a.reader.Fd()), false) {
		return false
	}
	var edge syscall.Stat_t
	after := opened{}
	if !p.inspectLeaf(&after, int(a.reader.Fd()), a.leaf.stat.Size) || !sameControlStat(after.stat, a.leaf.stat) || !sameFS(after.fs, a.leaf.fs) || !sameACL(after.acl, a.leaf.acl) || syscall.Fstatat(a.parent.fd, a.name, &edge, noFollowStat) != nil || !sameControlStat(edge, a.leaf.stat) {
		return false
	}
	b := make([]byte, secretformat.MaxKeyRingBytes+1)
	defer clear(b)
	n, e := a.reader.ReadAt(b, 0)
	if e != io.EOF || int64(n) != a.leaf.stat.Size || sha256.Sum256(b[:n]) != a.digest || !p.parentGuard(ctx, i) {
		return false
	}
	after = opened{}
	return p.inspectLeaf(&after, int(a.reader.Fd()), a.leaf.stat.Size) && sameControlStat(after.stat, a.leaf.stat) && sameFS(after.fs, a.leaf.fs) && sameACL(after.acl, a.leaf.acl) && syscall.Fstatat(a.parent.fd, a.name, &edge, noFollowStat) == nil && sameControlStat(edge, a.leaf.stat) && p.guard(ctx)
}
func (p *nativeInstallerPublishFiles) revalidate(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.storage == nil {
		return errInstallerPublish
	}
	p.storage.operation.Lock()
	defer p.storage.operation.Unlock()
	if !p.preflighted || !p.guard(ctx) {
		return errInstallerPublish
	}
	for i := range p.artifacts {
		if !p.parentGuard(ctx, i) || p.artifacts[i].ready && !p.fileGuard(ctx, i) {
			p.failed = true
			return errInstallerPublish
		}
	}
	return nil
}
func (p *nativeInstallerPublishFiles) close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return p.closeErr
	}
	p.closed = true
	// Join each ORIGINAL close once. Unconfirmed close keeps all later handles,
	// including parent anchors and the original environment lock, strongly held.
	for i := len(p.artifacts) - 1; i >= 0; i-- {
		a := &p.artifacts[i]
		if a.writer != nil && !a.writerCloseTried {
			a.writerCloseTried = true
			if a.writer.Close() != nil {
				p.closeErr = errIdentityLifetimeShutdown
			}
			a.writer = nil
		}
		if p.closeErr != nil {
			retainIdentityShutdown(p)
			return p.closeErr
		}
		if a.reader != nil && !a.readerCloseTried {
			a.readerCloseTried = true
			if a.reader.Close() != nil {
				p.closeErr = errIdentityLifetimeShutdown
			}
			a.reader = nil
		}
		if p.closeErr != nil {
			retainIdentityShutdown(p)
			return p.closeErr
		}
	}
	for i := len(p.artifacts) - 1; i >= 0; i-- {
		a := &p.artifacts[i]
		if a.hasParent {
			a.hasParent = false
			if syscall.Close(a.parent.fd) != nil {
				p.closeErr = errIdentityLifetimeShutdown
				retainIdentityShutdown(p)
				return p.closeErr
			}
		}
	}
	p.storage = nil
	return nil
}

func installerPublishOpenAt(parent int, name string, flags, mode int) (int, error) {
	if parent < 0 || name == "" || name == ".." || strings.ContainsAny(name, "/\x00") {
		return -1, errInstallerPublish
	}
	ptr, e := syscall.BytePtrFromString(name)
	if e != nil {
		return -1, errInstallerPublish
	}
	// #nosec G103 -- Fixed FreeBSD openat ABI, one privately derived component; no pathname override. Pointer is used only by this syscall.
	fd, _, errno := syscall.Syscall6(syscall.SYS_OPENAT, uintptr(parent), uintptr(unsafe.Pointer(ptr)), uintptr(flags), uintptr(mode), 0, 0)
	if errno != 0 {
		return -1, errInstallerPublish
	}
	return int(fd), nil
}

func installerPublishWriterFlags(fd int) bool {
	descriptor, _, e := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
	if e != 0 || descriptor&syscall.FD_CLOEXEC == 0 {
		return false
	}
	flags, _, e := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFL, 0)
	return e == 0 && flags&syscall.O_ACCMODE == syscall.O_WRONLY && flags&syscall.O_NONBLOCK != 0 && flags&storagePathOnly == 0
}
