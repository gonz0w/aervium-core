// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package installerbinding

import (
	"context"
	"io"
	"math"
	"strings"
	"syscall"
	"unsafe"

	"github.com/gonz0w/aervium-core/internal/localidentity"
)

const nativeSourcePathOnly = 0x00400000 // Reviewed FreeBSD O_PATH, no socket read/connect.

type nativeSourceNode struct {
	authenticationNativeNode
	path string
}
type nativeInstallationSources struct {
	ctx      context.Context
	plan     Plan
	initial  localidentity.Credentials
	chains   [5][]nativeSourceNode // control, pid, HBA, ident, socket
	group    uint32
	closed   bool
	closeErr error
}

func fixedNativeSourceOps() nativeSourceOps {
	return nativeSourceOps{root: localidentity.CaptureCredentials, open: openNativeInstallationSources, process: observeNativePostmaster}
}

func (h *nativeInstallationSources) live(attempt context.Context) bool {
	if h.closed || !nativeContextLive(h.ctx) || !nativeContextLive(attempt) {
		return false
	}
	c, err := localidentity.CaptureCredentials()
	return err == nil && root(h.initial, c) && nativeContextLive(h.ctx) && nativeContextLive(attempt)
}

func openNativeInstallationSources(ctx, attempt context.Context, plan *Plan, initial localidentity.Credentials) (nativeHeldSources, error) {
	h := &nativeInstallationSources{ctx: ctx, initial: initial}
	if ctx == nil || ctx.Err() != nil || attempt == nil || attempt.Err() != nil || plan == nil || !plan.valid || !root(initial, initial) {
		return h, ErrBinding
	}
	h.plan = *plan
	if !h.live(attempt) {
		return h, ErrBinding
	}
	release, err := syscall.Sysctl("kern.osrelease")
	if err != nil || !(release == "15.1-RELEASE" || strings.HasPrefix(release, "15.1-RELEASE-p")) || !h.live(attempt) {
		return h, ErrBinding
	}
	r, err := h.plan.Route()
	if err != nil || len(r.DataDirectory)+len("/global/pg_control") > 1023 || len(r.DataDirectory)+len("/postmaster.pid") > 1023 {
		return h, ErrBinding
	}
	paths := [...]string{r.DataDirectory + "/global/pg_control", r.DataDirectory + "/postmaster.pid", r.HBAFile, r.IdentFile, r.Address}
	for which, path := range paths {
		if !h.live(attempt) {
			return h, ErrBinding
		}
		fd, e := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
		if e != nil {
			return h, ErrBinding
		}
		h.chains[which] = append(h.chains[which], nativeSourceNode{authenticationNativeNode: authenticationNativeNode{fd: fd}, path: "/"})
		if !h.inspect(attempt, &h.chains[which][0], which, false) {
			return h, ErrBinding
		}
		parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
		for index, name := range parts {
			if !h.live(attempt) {
				return h, ErrBinding
			}
			parent := h.chains[which][len(h.chains[which])-1]
			var edge syscall.Stat_t
			if syscall.Fstatat(parent.fd, name, &edge, authenticationNoFollow) != nil {
				return h, ErrBinding
			}
			if !h.live(attempt) {
				return h, ErrBinding
			}
			leaf := index == len(parts)-1
			if which == 4 && leaf {
				fd, e = nativeSocketOpenAt(parent.fd, name)
			} else {
				fd, e = authenticationOpenAt(parent.fd, name, !leaf)
			}
			if e != nil {
				return h, ErrBinding
			}
			fullPath := strings.TrimSuffix(parent.path, "/") + "/" + name
			// Publish each raw FD before inspection; no os.File finalizer or
			// second close path can relinquish an uncertain original handle.
			h.chains[which] = append(h.chains[which], nativeSourceNode{authenticationNativeNode: authenticationNativeNode{fd: fd, name: name}, path: fullPath})
			n := &h.chains[which][len(h.chains[which])-1]
			if !h.inspect(attempt, n, which, leaf) || !nativeSourceSameStat(edge, n.stat, which == 0 && leaf) {
				return h, ErrBinding
			}
		}
	}
	if _, err := h.observe(attempt); err != nil {
		return h, ErrBinding
	}
	return h, nil
}

func nativeSocketOpenAt(parent int, name string) (int, error) {
	if parent < 0 || name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
		return -1, ErrBinding
	}
	p, err := syscall.BytePtrFromString(name)
	if err != nil {
		return -1, ErrBinding
	}
	flags := nativeSourcePathOnly | syscall.O_NOFOLLOW | syscall.O_CLOEXEC | syscall.O_NONBLOCK
	// #nosec G103 -- fixed reviewed FreeBSD openat/O_PATH ABI, checked single component and synchronous pointer. See existing M2-catalog-observer-native-socket.md.
	fd, _, errno := syscall.Syscall6(syscall.SYS_OPENAT, uintptr(parent), uintptr(unsafe.Pointer(p)), uintptr(flags), 0, 0, 0)
	if errno != 0 {
		return -1, ErrBinding
	}
	return int(fd), nil
}

func nativeSourceSameStat(a, b syscall.Stat_t, mutableControl bool) bool {
	if a.Mode&syscall.S_IFMT == syscall.S_IFDIR {
		// Directory content/link counts/times may change; original identity,
		// security, filesystem/ACL and every retained edge must still match.
		return a.Dev == b.Dev && a.Ino == b.Ino && a.Uid == b.Uid && a.Gid == b.Gid && a.Mode == b.Mode && a.Flags == b.Flags
	}
	if mutableControl {
		return a.Dev == b.Dev && a.Ino == b.Ino && a.Uid == b.Uid && a.Gid == b.Gid && a.Mode == b.Mode && a.Nlink == b.Nlink && a.Flags == b.Flags && a.Size == b.Size
	}
	return authenticationSameStat(a, b)
}

func (h *nativeInstallationSources) inspect(attempt context.Context, n *nativeSourceNode, which int, leaf bool) bool {
	if !h.live(attempt) {
		return false
	}
	fdflags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(n.fd), syscall.F_GETFD, 0)
	if errno != 0 || !h.live(attempt) {
		return false
	}
	status, _, statusErr := syscall.Syscall(syscall.SYS_FCNTL, uintptr(n.fd), syscall.F_GETFL, 0)
	pathOnly := which == 4 && leaf
	if statusErr != 0 || fdflags&syscall.FD_CLOEXEC == 0 || status&syscall.O_ACCMODE != syscall.O_RDONLY || status&syscall.O_NONBLOCK == 0 ||
		(status&nativeSourcePathOnly != 0) != pathOnly || !h.live(attempt) || syscall.Fstat(n.fd, &n.stat) != nil || !h.live(attempt) || n.stat.Flags != 0 || n.stat.Nlink == 0 || n.stat.Nlink > math.MaxUint32 {
		return false
	}
	s := n.stat
	private := false
	uid := h.plan.values.Owners.PostgresUID
	if leaf {
		if which == 4 {
			if s.Mode&syscall.S_IFMT != syscall.S_IFSOCK || s.Uid != uid || s.Gid != h.plan.values.Owners.SocketGID || s.Mode&07777 != 0770 || s.Nlink != 1 {
				return false
			}
		} else {
			if s.Mode&syscall.S_IFMT != syscall.S_IFREG || s.Uid != uid || s.Gid != h.group || s.Mode&07777 != 0600 || s.Nlink != 1 || s.Size < 1 {
				return false
			}
			limit := int64(MaxAuthenticationBytes)
			if which == 0 {
				limit = pgControlBytes
				if s.Size != limit {
					return false
				}
			} else if which == 1 {
				limit = maxPostmasterPIDBytes
			}
			if s.Size > limit {
				return false
			}
			private = true
		}
	} else {
		if s.Mode&syscall.S_IFMT != syscall.S_IFDIR || s.Mode&07022 != 0 || s.Uid != 0 && s.Uid != uid || n.path == "/" && s.Uid != 0 {
			return false
		}
		switch n.path {
		case h.plan.values.Database.DataDir:
			if s.Uid != uid || s.Gid == 0 || s.Gid > math.MaxInt32 || s.Gid == h.plan.values.Owners.SocketGID || s.Mode&07777 != 0700 {
				return false
			}
			if h.group == 0 {
				h.group = s.Gid
			}
			if h.group != s.Gid {
				return false
			}
			private = true
		case h.plan.values.Database.DataDir + "/global":
			if s.Uid != uid || s.Gid != h.group || s.Mode&07777 != 0700 {
				return false
			}
			private = true
		case h.plan.values.Database.SocketDir:
			if s.Uid != uid || s.Gid != h.plan.values.Owners.SocketGID || s.Mode&07777 != 0750 {
				return false
			}
		}
	}
	if !h.live(attempt) || syscall.Fstatfs(n.fd, &n.fs) != nil || !h.live(attempt) {
		return false
	}
	switch authenticationFSProfile(n.fs.Version, n.fs.Flags, n.fs.Fstypename) {
	case 1:
		return h.live(attempt)
	case 2:
		n.acl = authenticationACL{max: 254}
		if !h.live(attempt) {
			return false
		}
		// #nosec G103 -- existing fixed FreeBSD15.1 kernel ACL ABI with initialized 4088-byte output; no native qualification claimed.
		_, _, errno = syscall.Syscall(syscall.SYS___ACL_GET_FD, uintptr(n.fd), 4, uintptr(unsafe.Pointer(&n.acl)))
		if errno != 0 || !h.live(attempt) {
			return false
		}
		if pathOnly {
			return nativeSourceSocketACLSafe(n.acl)
		}
		return authenticationACLSafe(n.acl, private)
	default:
		return false
	}
}

func (h *nativeInstallationSources) observe(attempt context.Context) (nativeSourceObservation, error) {
	if !h.live(attempt) {
		return nativeSourceObservation{}, ErrBinding
	}
	seen := make(map[[2]uint64]string)
	paths := make(map[string][2]uint64)
	for which, chain := range h.chains {
		if len(chain) < 3 {
			return nativeSourceObservation{}, ErrBinding
		}
		for i, before := range chain {
			after := nativeSourceNode{authenticationNativeNode: authenticationNativeNode{fd: before.fd, name: before.name}, path: before.path}
			mutable := which == 0 && i == len(chain)-1
			if !h.inspect(attempt, &after, which, i == len(chain)-1) || !nativeSourceSameStat(before.stat, after.stat, mutable) ||
				!authenticationSameFS(before.fs, after.fs) || before.acl != after.acl {
				return nativeSourceObservation{}, ErrBinding
			}
			key := [2]uint64{uint64(before.stat.Dev), before.stat.Ino}
			if previous, ok := seen[key]; ok && previous != before.path {
				return nativeSourceObservation{}, ErrBinding
			}
			if previous, ok := paths[before.path]; ok && previous != key {
				return nativeSourceObservation{}, ErrBinding
			}
			seen[key] = before.path
			paths[before.path] = key
			if i > 0 {
				var edge syscall.Stat_t
				if !h.live(attempt) || syscall.Fstatat(chain[i-1].fd, before.name, &edge, authenticationNoFollow) != nil || !h.live(attempt) || !nativeSourceSameStat(before.stat, edge, mutable) {
					return nativeSourceObservation{}, ErrBinding
				}
			}
		}
	}
	var result nativeSourceObservation
	for which, chain := range h.chains {
		last := chain[len(chain)-1].stat
		node := authenticationNode(last, Regular)
		switch which {
		case 0:
			result.control = node
			result.global = authenticationNode(chain[len(chain)-2].stat, Directory)
			result.data = authenticationNode(chain[len(chain)-3].stat, Directory)
		case 1:
			result.pid = node
		case 2:
			result.hba = node
		case 3:
			result.ident = node
		case 4:
			result.socket = authenticationNode(last, Socket)
			result.socketDirectory = authenticationNode(chain[len(chain)-2].stat, Directory)
		}
		if which < 4 {
			result.sizes[which] = last.Size
		}
	}
	return result, nil
}

func (h *nativeInstallationSources) readAt(attempt context.Context, which int, b []byte, offset int64) (int, error) {
	if !h.live(attempt) || which < 0 || which >= 4 || len(h.chains[which]) < 3 || len(b) > MaxAuthenticationBytes+1 || offset < 0 || offset > MaxAuthenticationBytes {
		return 0, ErrBinding
	}
	chain := h.chains[which]
	n, err := syscall.Pread(chain[len(chain)-1].fd, b, offset)
	if err == nil && n == 0 {
		return 0, io.EOF
	}
	return n, err
}

func (h *nativeInstallationSources) close() error {
	if h.closed {
		return h.closeErr
	}
	h.closed = true
	for which := len(h.chains) - 1; which >= 0; which-- {
		for i := len(h.chains[which]) - 1; i >= 0; i-- {
			if syscall.Close(h.chains[which][i].fd) != nil {
				h.closeErr = ErrNativeCleanup
			}
		}
	}
	return h.closeErr
}

func observeNativePostmaster(ctx context.Context, pid, uid, gid uint32) (nativeProcessIdentity, error) {
	if !nativeContextLive(ctx) || pid == 0 || pid > math.MaxInt32 {
		return nativeProcessIdentity{}, ErrBinding
	}
	// Fixed CTL_KERN/KERN_PROC/KERN_PROC_PID request. One exact buffer and one
	// syscall: no enumeration, size retry, signal, FindProcess or Wait.
	// https://github.com/freebsd/freebsd-src/blob/893c7c99b60dd500a1ad30de667713e2400de15a/sys/sys/sysctl.h
	mib := [4]int32{1, 14, 1, int32(pid)}
	var data [1088]byte
	size := uintptr(len(data))
	// #nosec G103 -- fixed pinned FreeBSD sysctl/kinfo_proc ABI and bounded synchronous original-PID buffer, no native execution evidence.
	_, _, errno := syscall.Syscall6(syscall.SYS___SYSCTL, uintptr(unsafe.Pointer(&mib[0])), 4, uintptr(unsafe.Pointer(&data[0])), uintptr(unsafe.Pointer(&size)), 0, 0)
	if errno != 0 || size != uintptr(len(data)) || !nativeContextLive(ctx) {
		return nativeProcessIdentity{}, ErrBinding
	}
	return parseNativeProcess(data[:], pid, uid, gid)
}
