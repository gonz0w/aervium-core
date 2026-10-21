// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package installerbinding

import (
	"context"
	"os"
	"strings"
	"syscall"
	"unsafe"

	"github.com/gonz0w/aervium-core/internal/localidentity"
)

// Existing source-reviewed FreeBSD 15.1 ABI/profile, not new native evidence.
const authenticationNoFollow = 0x200

type authenticationNativeNode struct {
	fd   int
	name string
	stat syscall.Stat_t
	fs   syscall.Statfs_t
	acl  authenticationACL
}
type authenticationNativeSource struct {
	ctx      context.Context
	nodes    []authenticationNativeNode
	file     *os.File
	expected Provenance
	which    int
	closed   bool
	closeErr error
}

func (p *Plan) holdAuthenticationSources(ctx context.Context, expected Provenance) (*authenticationSources, error) {
	if ctx == nil || ctx.Err() != nil || p == nil || !p.valid || !p.provenance(expected) {
		return nil, ErrBinding
	}
	if _, ok := ctx.Deadline(); !ok {
		return nil, ErrBinding
	}
	release, err := syscall.Sysctl("kern.osrelease")
	if err != nil || !(release == "15.1-RELEASE" || strings.HasPrefix(release, "15.1-RELEASE-p")) {
		return nil, ErrBinding
	}
	return p.acquireAuthenticationSources(ctx, expected, authenticationSourceOps{root: localidentity.CaptureCredentials, open: openAuthenticationNativeSource})
}

func openAuthenticationNativeSource(ctx context.Context, p *Plan, expected Provenance, which int) (authenticationHeldSource, error) {
	h := &authenticationNativeSource{ctx: ctx, expected: expected, which: which}
	route, err := p.Route()
	if err != nil || ctx.Err() != nil || !p.provenance(expected) || which < 0 || which > 1 {
		return h, ErrBinding
	}
	path := route.HBAFile
	if which == 1 {
		path = route.IdentFile
	}
	fd, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return h, ErrBinding
	}
	h.nodes = append(h.nodes, authenticationNativeNode{fd: fd})
	if !h.inspect(&h.nodes[0], false, false) {
		return h, ErrBinding
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for i, name := range parts {
		parent := h.nodes[len(h.nodes)-1].fd
		var entry syscall.Stat_t
		if ctx.Err() != nil || syscall.Fstatat(parent, name, &entry, authenticationNoFollow) != nil {
			return h, ErrBinding
		}
		leaf := i == len(parts)-1
		fd, err = authenticationOpenAt(parent, name, !leaf)
		if err != nil {
			return h, ErrBinding
		}
		h.nodes = append(h.nodes, authenticationNativeNode{fd: fd, name: name})
		n := &h.nodes[len(h.nodes)-1]
		data := i == len(parts)-2
		if !h.inspect(n, leaf, data) || !authenticationSameStat(entry, n.stat) {
			return h, ErrBinding
		}
	}
	last := &h.nodes[len(h.nodes)-1]
	h.file = os.NewFile(uintptr(last.fd), "installer-authentication-source")
	if h.file == nil {
		return h, ErrBinding
	}
	// file now owns exactly this original descriptor; close never closes it a
	// second time through the node record, even after an uncertain close result.
	if _, err = h.observe(); err != nil {
		return h, ErrBinding
	}
	return h, nil
}

func authenticationOpenAt(parent int, name string, directory bool) (int, error) {
	if parent < 0 || name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
		return -1, ErrBinding
	}
	p, err := syscall.BytePtrFromString(name)
	if err != nil {
		return -1, ErrBinding
	}
	flags := syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC | syscall.O_NONBLOCK
	if directory {
		flags |= syscall.O_DIRECTORY
	}
	// #nosec G103 -- fixed FreeBSD openat ABI, zero creation mode and one checked component; synchronous pointer conversion follows existing keycustody profile.
	fd, _, errno := syscall.Syscall6(syscall.SYS_OPENAT, uintptr(parent), uintptr(unsafe.Pointer(p)), uintptr(flags), 0, 0, 0)
	if errno != 0 {
		return -1, ErrBinding
	}
	return int(fd), nil
}

func authenticationNode(s syscall.Stat_t, kind Kind) Node {
	if s.Nlink > 4294967295 {
		return Node{} // Never truncate a native link count into expected metadata.
	}
	return Node{Device: uint64(s.Dev), Inode: s.Ino, UID: s.Uid, GID: s.Gid, Mode: s.Mode & 07777, Kind: kind, Links: uint32(s.Nlink)}
}
func authenticationSameStat(a, b syscall.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Uid == b.Uid && a.Gid == b.Gid && a.Mode == b.Mode && a.Nlink == b.Nlink && a.Flags == b.Flags && a.Size == b.Size && a.Mtimespec == b.Mtimespec && a.Ctimespec == b.Ctimespec
}
func authenticationSameFS(a, b syscall.Statfs_t) bool {
	return a.Version == b.Version && a.Type == b.Type && a.Flags == b.Flags && a.Fsid == b.Fsid && a.Fstypename == b.Fstypename
}
func (h *authenticationNativeSource) inspect(n *authenticationNativeNode, leaf, data bool) bool {
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(n.fd), syscall.F_GETFD, 0)
	if h.ctx.Err() != nil || errno != 0 || flags&syscall.FD_CLOEXEC == 0 || syscall.Fstat(n.fd, &n.stat) != nil || n.stat.Flags != 0 {
		return false
	}
	s := n.stat
	if leaf {
		want := h.expected.HBA.Node
		if h.which == 1 {
			want = h.expected.Ident.Node
		}
		if s.Mode&syscall.S_IFMT != syscall.S_IFREG || authenticationNode(s, Regular) != want || s.Nlink != 1 || s.Size < 1 || s.Size > MaxAuthenticationBytes {
			return false
		}
	} else if data {
		if s.Mode&syscall.S_IFMT != syscall.S_IFDIR || authenticationNode(s, Directory) != h.expected.DataDirectory {
			return false
		}
	} else if s.Mode&syscall.S_IFMT != syscall.S_IFDIR || s.Uid != 0 || s.Mode&07022 != 0 {
		return false
	}
	if syscall.Fstatfs(n.fd, &n.fs) != nil {
		return false
	}
	switch authenticationFSProfile(n.fs.Version, n.fs.Flags, n.fs.Fstypename) {
	case 1:
		return true
	case 2:
		n.acl = authenticationACL{max: 254}
		// #nosec G103 -- existing FreeBSD15.1 kernel ACL ABI, fixed initialized 4088-byte output; source/cross-build only, native qualification remains mandatory.
		_, _, errno = syscall.Syscall(syscall.SYS___ACL_GET_FD, uintptr(n.fd), 4, uintptr(unsafe.Pointer(&n.acl)))
		return errno == 0 && authenticationACLSafe(n.acl, leaf || data)
	default:
		return false
	}
}

func (h *authenticationNativeSource) observe() (authenticationSourceObservation, error) {
	if h.closed || h.file == nil || len(h.nodes) < 3 || h.ctx.Err() != nil {
		return authenticationSourceObservation{}, ErrBinding
	}
	for i, before := range h.nodes {
		after := authenticationNativeNode{fd: before.fd, name: before.name}
		if !h.inspect(&after, i == len(h.nodes)-1, i == len(h.nodes)-2) || !authenticationSameStat(before.stat, after.stat) || !authenticationSameFS(before.fs, after.fs) || before.acl != after.acl {
			return authenticationSourceObservation{}, ErrBinding
		}
		if i > 0 {
			var edge syscall.Stat_t
			if syscall.Fstatat(h.nodes[i-1].fd, before.name, &edge, authenticationNoFollow) != nil || !authenticationSameStat(before.stat, edge) {
				return authenticationSourceObservation{}, ErrBinding
			}
		}
	}
	last, directory := h.nodes[len(h.nodes)-1].stat, h.nodes[len(h.nodes)-2].stat
	return authenticationSourceObservation{directory: authenticationNode(directory, Directory), file: authenticationNode(last, Regular), bytes: last.Size}, nil
}
func (h *authenticationNativeSource) readAt(b []byte, offset int64) (int, error) {
	if h.closed || h.file == nil || h.ctx.Err() != nil || len(b) > MaxAuthenticationBytes+1 || offset < 0 || offset > MaxAuthenticationBytes {
		return 0, ErrBinding
	}
	return h.file.ReadAt(b, offset)
}
func (h *authenticationNativeSource) close() error {
	if h.closed {
		return h.closeErr
	}
	h.closed = true
	last := len(h.nodes) - 1
	if h.file != nil {
		if h.file.Close() != nil {
			h.closeErr = errAuthenticationCleanup
		}
		last--
	}
	for i := last; i >= 0; i-- {
		if syscall.Close(h.nodes[i].fd) != nil {
			h.closeErr = errAuthenticationCleanup
		}
	}
	return h.closeErr
}
