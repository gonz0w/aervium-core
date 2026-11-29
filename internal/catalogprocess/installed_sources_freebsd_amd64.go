// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package catalogprocess

import (
	"context"
	"os"
	"strings"
	"syscall"
	"unsafe"

	"github.com/gonz0w/aervium-core/internal/localidentity"
)

// Same source-reviewed FreeBSD 15.1 descriptor/filesystem/ACL ABI as keycustody.
// New installed source/seal behavior still requires independent native evidence.
const sourceNoFollowStat = 0x200

type sourceACLEntry struct {
	tag, id, perm uint32
	typ, flags    uint16
}
type sourceACL struct {
	max, count uint32
	spare      [4]int32
	entries    [254]sourceACLEntry
}
type nativeSourceNode struct {
	fd         int
	owned      bool
	path, name string
	stat       syscall.Stat_t
	fs         syscall.Statfs_t
	acl        sourceACL
	leaf       bool
}
type nativeSourceWriter struct {
	file   *os.File
	closed bool
	err    error
}
type nativeInstalledSource struct {
	ctx      context.Context
	policy   installedSourcePolicy
	nodes    []nativeSourceNode
	file     *os.File
	writers  []*nativeSourceWriter
	closed   bool
	closeErr error
	recovery bool
}

func (*nativeInstalledSource) String() string     { return "[native installed source redacted]" }
func (h *nativeInstalledSource) GoString() string { return h.String() }

func newNativeInstalledSources(ctx context.Context, bundle, seed string) (*installedSources, error) {
	return newNativeInstalledSourcesProfile(ctx, bundle, seed, false)
}
func newNativeFullInstalledSources(ctx context.Context, bundle, seed string) (*installedSources, error) {
	return newNativeInstalledSourcesProfile(ctx, bundle, seed, true)
}
func newNativeInstalledSourcesProfile(ctx context.Context, bundle, seed string, full bool) (*installedSources, error) {
	if !liveContext(ctx) {
		return nil, errInstalled
	}
	release, e := syscall.Sysctl("kern.osrelease")
	if e != nil || !(release == "15.1-RELEASE" || strings.HasPrefix(release, "15.1-RELEASE-p")) {
		return nil, errInstalled
	}
	seal := sealNativeInstalledTarget
	if full {
		seal = sealNativeFullInstalledTarget
	}
	return newInstalledSourcesProfile(ctx, bundle, seed, installedSourceOps{open: openNativeInstalledSource, root: localidentity.CaptureCredentials, seal: seal}, full)
}
func sourceOpenAt(parent int, name string, flags int, mode uint32) (int, error) {
	if parent < 0 || name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
		return -1, errInstalled
	}
	p, e := syscall.BytePtrFromString(name)
	if e != nil {
		return -1, errInstalled
	}
	// #nosec G103 -- fixed FreeBSD openat ABI and one checked component; pointer conversion stays in the synchronous syscall expression (existing keycustody source profile).
	fd, _, errno := syscall.Syscall6(syscall.SYS_OPENAT, uintptr(parent), uintptr(unsafe.Pointer(p)), uintptr(flags|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK), uintptr(mode), 0, 0)
	if errno != 0 {
		return -1, errInstalled
	}
	return int(fd), nil
}
func sourceFDCloseExec(fd int) bool {
	v, _, e := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
	return e == 0 && v&syscall.FD_CLOEXEC != 0
}
func sourceSameStat(a, b syscall.Stat_t, directory bool) bool {
	if a.Dev != b.Dev || a.Ino != b.Ino || a.Uid != b.Uid || a.Gid != b.Gid || a.Mode != b.Mode || a.Flags != b.Flags {
		return false
	}
	return directory || a.Nlink == b.Nlink && a.Size == b.Size && a.Mtimespec == b.Mtimespec && a.Ctimespec == b.Ctimespec
}
func sourceSameFS(a, b syscall.Statfs_t) bool {
	return a.Version == b.Version && a.Type == b.Type && a.Flags == b.Flags && a.Fsid == b.Fsid && a.Fstypename == b.Fstypename
}
func sourceACLAdmit(a sourceACL, profile int) bool {
	if a.max != 254 || a.count != 3 || a.spare != ([4]int32{}) {
		return false
	}
	const metadata = uint32(0x40 | 0x200 | 0x1000 | 0x8000)
	for i, tag := range [3]uint32{1, 4, 0x40} {
		e := a.entries[i]
		if e.tag != tag || e.id != ^uint32(0) || e.typ != 0x100 || e.flags != 0 || e.perm & ^uint32(0xffff&^0x6) != 0 {
			return false
		}
		if i == 0 {
			continue
		}
		allowed := metadata
		switch profile {
		case 0:
			allowed |= 0x8 | 0x1 // safe walked ancestor
		case 1:
			allowed |= 0x8 // public regular data
		case 2:
			allowed |= 0x8 | 0x1 // fixed executable
		case 3: // private postgres directory/config
		case 4:
			if i == 1 {
				allowed |= 0x8
			} // target file: group read, other metadata
		case 5:
			if i == 1 {
				allowed |= 0x8 | 0x1
			} // frozen target namespace
		case 6:
			if i == 1 {
				allowed |= 0x39
			} // socket group: read/write/append/execute, no ACL/owner/attribute mutation
		default:
			return false
		}
		if e.perm & ^allowed != 0 {
			return false
		}
		if profile == 4 && i == 1 && e.perm&0x8 == 0 || profile == 5 && i == 1 && e.perm&0x9 != 0x9 || profile == 6 && i == 1 && e.perm&0x39 != 0x39 {
			return false
		}
	}
	return true
}
func (h *nativeInstalledSource) inspect(n *nativeSourceNode) bool {
	if !liveContext(h.ctx) || !sourceFDCloseExec(n.fd) || syscall.Fstat(n.fd, &n.stat) != nil || n.stat.Flags != 0 {
		return false
	}
	s := n.stat
	profile := 0
	if n.leaf {
		p := h.policy.row
		kind := uint16(syscall.S_IFREG)
		if p.kind == "directory" {
			kind = syscall.S_IFDIR
		}
		if s.Mode&syscall.S_IFMT != kind || int64(s.Uid) != p.uid || int64(s.Gid) != p.gid || int64(s.Mode&07777) != p.mode {
			return false
		}
		if kind == syscall.S_IFREG && (s.Nlink != 1 || s.Size < 1 || s.Size > h.policy.cap) {
			return false
		}
		profile = 1
		if p.mode == 0555 || p.mode == 0755 && fullPGContentPath(p.path) {
			profile = 2
		}
		if p.mode == 0600 || p.kind == "directory" {
			profile = 3
		}
		if p.mode == 0440 {
			profile = 4
		}
	} else if n.path == installedPGData {
		if s.Mode&syscall.S_IFMT != syscall.S_IFDIR || int64(s.Uid) != h.policy.row.uid || int64(s.Gid) != h.policy.row.gid || s.Mode&07777 != 0700 {
			return false
		}
		profile = 3
	} else if sourceTargetNamespace(n.path) {
		if s.Mode&syscall.S_IFMT != syscall.S_IFDIR || s.Uid != 0 || int64(s.Gid) != h.policy.row.gid || s.Mode&07777 != 0550 {
			return false
		}
		profile = 5
	} else if s.Mode&syscall.S_IFMT != syscall.S_IFDIR || s.Uid != 0 || s.Gid != 0 || s.Mode&07022 != 0 {
		return false
	}
	return sourceInspectFS(n, profile)
}

// Shared exact filesystem/ACL inspection; callers select their own leaf/ancestor policies.
func sourceInspectFS(n *nativeSourceNode, profile int) bool {
	if syscall.Fstatfs(n.fd, &n.fs) != nil || n.fs.Version != 0x20140518 || n.fs.Flags&0x1000 == 0 || n.fs.Flags&0x20 != 0 {
		return false
	}
	n.acl = sourceACL{}
	switch n.fs.Fstypename {
	case [16]int8{'u', 'f', 's'}:
		return n.fs.Flags&(0x08000000|0x10) == 0
	case [16]int8{'z', 'f', 's'}:
		if n.fs.Flags&0x10 == 0 || n.fs.Flags&0x08000000 != 0 {
			return false
		}
		n.acl.max = 254
		// #nosec G103 -- initialized fixed 4088-byte FreeBSD kernel ACL buffer; reviewed keycustody ABI, synchronous descriptor syscall, no arbitrary memory.
		_, _, e := syscall.Syscall(syscall.SYS___ACL_GET_FD, uintptr(n.fd), 4, uintptr(unsafe.Pointer(&n.acl)))
		return e == 0 && sourceACLAdmit(n.acl, profile)
	default:
		return false
	}
}
func openNativeInstalledSource(ctx context.Context, p installedSourcePolicy) (installedHeldSource, error) {
	h := &nativeInstalledSource{ctx: ctx, policy: p}
	if !liveContext(ctx) || !(installedCustodyPath(p.row.path, p.row.kind) || fullInstalledCustodyPath(p.row.path, p.row.kind) || p.row.kind == "content" && fullPGContentPath(p.row.path) || (p.row.path == childTargetPath || p.row.path == fullChildTargetPath) && p.row.kind == "content") || strings.Contains(p.row.path, "//") {
		return h, errInstalled
	}
	parts := strings.Split(strings.TrimPrefix(p.row.path, "/"), "/")
	if len(parts) > 8 {
		return h, errInstalled
	}
	fd, e := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if e != nil {
		return h, errInstalled
	}
	h.nodes = append(h.nodes, nativeSourceNode{fd: fd, owned: true, path: "/"})
	if !h.inspect(&h.nodes[0]) {
		return h, errInstalled
	}
	path := ""
	for i, name := range parts {
		parent := &h.nodes[len(h.nodes)-1]
		var entry syscall.Stat_t
		if !liveContext(ctx) || syscall.Fstatat(parent.fd, name, &entry, sourceNoFollowStat) != nil {
			return h, errInstalled
		}
		flags := syscall.O_RDONLY
		leaf := i == len(parts)-1
		if !leaf || p.row.kind == "directory" {
			flags |= syscall.O_DIRECTORY
		}
		fd, e = sourceOpenAt(parent.fd, name, flags, 0)
		if e != nil {
			return h, errInstalled
		}
		path += "/" + name
		h.nodes = append(h.nodes, nativeSourceNode{fd: fd, owned: true, path: path, name: name, leaf: leaf})
		n := &h.nodes[len(h.nodes)-1]
		if !h.inspect(n) || !sourceSameStat(entry, n.stat, n.stat.Mode&syscall.S_IFMT == syscall.S_IFDIR) {
			return h, errInstalled
		}
	}
	last := &h.nodes[len(h.nodes)-1]
	h.file = os.NewFile(uintptr(last.fd), "catalog-source")
	if h.file == nil {
		return h, errInstalled
	}
	last.owned = false
	if _, e = h.observe(); e != nil {
		return h, errInstalled
	}
	return h, nil
}
func (h *nativeInstalledSource) observe() (installedFile, error) {
	if h.closed || h.file == nil || len(h.nodes) < 2 || !liveContext(h.ctx) {
		return installedFile{}, errInstalled
	}
	for i, before := range h.nodes {
		after := nativeSourceNode{fd: before.fd, path: before.path, name: before.name, leaf: before.leaf}
		if !h.inspect(&after) || !sourceSameStat(before.stat, after.stat, before.stat.Mode&syscall.S_IFMT == syscall.S_IFDIR) || !sourceSameFS(before.fs, after.fs) || before.acl != after.acl {
			return installedFile{}, errInstalled
		}
		if i > 0 {
			var edge syscall.Stat_t
			if syscall.Fstatat(h.nodes[i-1].fd, before.name, &edge, sourceNoFollowStat) != nil || !sourceSameStat(edge, before.stat, before.stat.Mode&syscall.S_IFMT == syscall.S_IFDIR) {
				return installedFile{}, errInstalled
			}
		}
	}
	s := h.nodes[len(h.nodes)-1].stat
	p := h.policy.row
	if uint64(s.Dev) > 9223372036854775807 || s.Ino > 9223372036854775807 {
		return installedFile{}, errInstalled
	}
	r := installedFile{path: p.path, kind: p.kind, device: int64(s.Dev), inode: int64(s.Ino), uid: int64(s.Uid), gid: int64(s.Gid), mode: int64(s.Mode & 07777), flags: int64(s.Flags)}
	if p.kind != "directory" {
		r.bytes = s.Size
		r.links = 1 // inspect already requires the actual native Nlink to be exactly one
	}
	return r, nil
}
func (h *nativeInstalledSource) readAt(b []byte, offset int64) (int, error) {
	if h.closed || h.file == nil || h.policy.row.kind != "content" || !liveContext(h.ctx) || len(b) > 65536 || offset < 0 {
		return 0, errInstalled
	}
	return h.file.ReadAt(b, offset)
}
func (h *nativeInstalledSource) close() error {
	if h.closed {
		return h.closeErr
	}
	h.closed = true
	if h.file != nil && h.file.Close() != nil {
		h.closeErr = errCleanup
	}
	for _, w := range h.writers {
		if !w.closed {
			w.closed = true
			if w.file.Close() != nil {
				w.err = errCleanup
			}
		}
		if w.err != nil {
			h.closeErr = errCleanup
		}
	}
	for i := len(h.nodes) - 1; i >= 0; i-- {
		n := &h.nodes[i]
		if n.owned {
			n.owned = false
			if syscall.Close(n.fd) != nil {
				h.closeErr = errCleanup
			}
		}
	}
	if h.recovery {
		h.closeErr = errCleanup
	}
	return h.closeErr
}

// Exclusive disposable creation only. Failure retains created paths for outer
// recovery/VM destruction; there is no unlink/overwrite/repair/retry operation.
// Writer close is recorded once and joined before read-only reopening/readiness.
func sealNativeInstalledTarget(ctx context.Context, gid int64, b []byte) (installedHeldSource, error) {
	return sealNativeInstalledTargetProfile(ctx, gid, b, false)
}
func sealNativeFullInstalledTarget(ctx context.Context, gid int64, b []byte) (installedHeldSource, error) {
	return sealNativeInstalledTargetProfile(ctx, gid, b, true)
}
func sealNativeInstalledTargetProfile(ctx context.Context, gid int64, b []byte, full bool) (installedHeldSource, error) {
	targetPath, namespaceName := childTargetPath, "aervium-schema-role"
	if full {
		targetPath, namespaceName = fullChildTargetPath, "aervium-schema-full"
	}
	p := installedSourcePolicy{row: installedFile{path: targetPath, kind: "content", uid: 0, gid: gid, mode: 0440, bytes: int64(len(b)), links: 1, sha: installedHash(b)}, cap: 8192}
	h := &nativeInstalledSource{ctx: ctx, policy: p}
	if !liveContext(ctx) || gid < 1 || gid > 2147483647 || len(b) < 1 || len(b) > 8192 {
		return h, errInstalled
	}
	fd, e := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return h, errInstalled
	}
	h.nodes = append(h.nodes, nativeSourceNode{fd: fd, owned: true, path: "/"})
	if !h.inspect(&h.nodes[0]) {
		return h, errInstalled
	}
	for _, name := range []string{"var", "run"} {
		parent := h.nodes[len(h.nodes)-1]
		var edge syscall.Stat_t
		if !liveContext(ctx) || syscall.Fstatat(parent.fd, name, &edge, sourceNoFollowStat) != nil {
			return h, errInstalled
		}
		fd, e = sourceOpenAt(parent.fd, name, syscall.O_RDONLY|syscall.O_DIRECTORY, 0)
		if e != nil {
			return h, errInstalled
		}
		path := parent.path
		if path == "/" {
			path = ""
		}
		h.nodes = append(h.nodes, nativeSourceNode{fd: fd, owned: true, path: path + "/" + name, name: name})
		n := &h.nodes[len(h.nodes)-1]
		if !h.inspect(n) || !sourceSameStat(edge, n.stat, true) {
			return h, errInstalled
		}
	}
	parent := h.nodes[len(h.nodes)-1]
	name, e := syscall.BytePtrFromString(namespaceName)
	if e != nil {
		return h, errInstalled
	}
	if !liveContext(ctx) {
		return h, errInstalled
	}
	h.recovery = true // preserve possible/partial namespace creation on every failure
	// #nosec G103 -- fixed mkdirat name/0700 mode under the held root namespace; synchronous checked FreeBSD ABI, never a caller pathname.
	_, _, errno := syscall.Syscall(syscall.SYS_MKDIRAT, uintptr(parent.fd), uintptr(unsafe.Pointer(name)), 0700)
	if errno != 0 {
		return h, errInstalled
	}
	fd, e = sourceOpenAt(parent.fd, namespaceName, syscall.O_RDONLY|syscall.O_DIRECTORY, 0)
	if e != nil {
		return h, errInstalled
	}
	h.nodes = append(h.nodes, nativeSourceNode{fd: fd, owned: true, path: "/var/run/" + namespaceName, name: namespaceName})
	var initial syscall.Stat_t
	if !liveContext(ctx) || syscall.Fstat(fd, &initial) != nil || initial.Uid != 0 || initial.Mode&syscall.S_IFMT != syscall.S_IFDIR || initial.Mode&07077 != 0 || initial.Flags != 0 || syscall.Fchown(fd, 0, int(gid)) != nil || syscall.Fchmod(fd, 0550) != nil || !h.inspect(&h.nodes[len(h.nodes)-1]) {
		return h, errInstalled
	}
	namespace := h.nodes[len(h.nodes)-1]
	wfd, e := sourceOpenAt(namespace.fd, "target-v1.json", syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL, 0600)
	if e != nil {
		return h, errInstalled
	}
	// Register sole writable descriptor ownership before inspecting/writing.
	wf := os.NewFile(uintptr(wfd), "catalog-target-writer")
	if wf == nil {
		h.nodes = append(h.nodes, nativeSourceNode{fd: wfd, owned: true})
		return h, errInstalled
	}
	w := &nativeSourceWriter{file: wf}
	h.writers = append(h.writers, w)
	var writable syscall.Stat_t
	if !sourceFDCloseExec(wfd) || syscall.Fchown(wfd, 0, int(gid)) != nil || syscall.Fchmod(wfd, 0600) != nil || syscall.Fstat(wfd, &writable) != nil || writable.Uid != 0 || int64(writable.Gid) != gid || writable.Mode&syscall.S_IFMT != syscall.S_IFREG || writable.Mode&07777 != 0600 || writable.Size != 0 || writable.Nlink != 1 || writable.Flags != 0 {
		return h, errInstalled
	}
	for written := 0; written < len(b); {
		if !liveContext(ctx) {
			return h, errInstalled
		}
		n, e := wf.Write(b[written:])
		if e != nil || n <= 0 || n > len(b)-written {
			return h, errInstalled
		}
		written += n
	}
	if !liveContext(ctx) || syscall.Fchown(wfd, 0, int(gid)) != nil || syscall.Fchmod(wfd, 0440) != nil || wf.Sync() != nil {
		return h, errInstalled
	}
	sealed := nativeSourceNode{fd: wfd, path: p.row.path, name: "target-v1.json", leaf: true}
	if !h.inspect(&sealed) || sealed.stat.Size != int64(len(b)) {
		return h, errInstalled
	}
	w.closed = true
	if wf.Close() != nil {
		w.err = errCleanup
		return h, errInstalled
	}
	if !liveContext(ctx) || syscall.Fsync(namespace.fd) != nil || syscall.Fsync(parent.fd) != nil {
		return h, errInstalled
	}
	rfd, e := sourceOpenAt(namespace.fd, "target-v1.json", syscall.O_RDONLY, 0)
	if e != nil {
		return h, errInstalled
	}
	h.nodes = append(h.nodes, nativeSourceNode{fd: rfd, owned: true, path: p.row.path, name: "target-v1.json", leaf: true})
	last := &h.nodes[len(h.nodes)-1]
	if !h.inspect(last) || !sourceSameStat(sealed.stat, last.stat, false) || !sourceSameFS(sealed.fs, last.fs) || sealed.acl != last.acl {
		return h, errInstalled
	}
	h.file = os.NewFile(uintptr(rfd), "catalog-target-reader")
	if h.file == nil {
		return h, errInstalled
	}
	last.owned = false
	if _, e = h.observe(); e != nil {
		return h, errInstalled
	}
	h.recovery = false // all created objects are now independently held and guarded
	return h, nil
}
