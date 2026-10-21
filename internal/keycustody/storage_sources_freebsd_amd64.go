// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
)

// FreeBSD's source-reviewed O_PATH retains the final directory vnode without
// opening its contents. See M2-catalog-observer-native-socket.md. It is never
// used for the lock, key bytes, directory enumeration or database access.
const storagePathOnly = 0x00400000

type storageAnchor struct {
	kind  string
	uid   uint32
	gid   uint32
	nodes []opened
}

type nativeHeldStorageSources struct {
	operation sync.Mutex
	terminal  atomic.Bool
	closeOnce sync.Once
	closeErr  error
	attempted bool
	invalid   bool
	ready     bool
	anchors   [8]storageAnchor
	lock      opened
	hasLock   bool
	lockTried bool
	locked    bool
	operator  uint32
}

// Construction has no filesystem, kernel-lock or credential effects. The
// surrounding owner must root this holder before calling its first operation.
func newHeldStorageSources() heldStorageSources { return &nativeHeldStorageSources{} }

func (h *nativeHeldStorageSources) open(config *durableconfig.Config) (result error) {
	h.operation.Lock()
	defer h.operation.Unlock()
	defer func() {
		if result != nil {
			h.invalid = true
		}
	}()
	if h.terminal.Load() || h.invalid || h.attempted || config == nil {
		return errStorageAdmission
	}
	h.attempted = true
	// Copy before the first syscall; a legitimate replacement of the caller's
	// Config cannot retarget the held plan or its later lock operation.
	owned := *config
	values, err := owned.Values()
	targets, targetErr := owned.Targets()
	_, lockPath, lockErr := owned.ControlFiles()
	if err != nil || targetErr != nil || lockErr != nil {
		return errStorageAdmission
	}
	if _, ok := components(lockPath); !ok {
		return errStorageAdmission
	}
	if !heldControlProfile() {
		return ErrUnsupported
	}
	h.operator = values.Owners.OperatorGID
	kinds := [8]string{"control", "state", "key", "database-data", "socket", "backup", "export", "profile"}
	for i, target := range targets {
		if target.Kind != kinds[i] {
			return errStorageAdmission
		}
		a := &h.anchors[i]
		a.kind = target.Kind
		switch target.Kind {
		case "control":
			a.uid, a.gid = 0, values.Owners.OperatorGID
		case "socket":
			a.uid, a.gid = values.Owners.PostgresUID, values.Owners.SocketGID
		case "database-data":
			a.uid = values.Owners.PostgresUID
		case "state", "key", "backup", "export", "profile":
			a.uid = values.Owners.WriterUID
		default:
			return errStorageAdmission
		}
		parts, ok := components(target.Path)
		if !ok || !h.openStorageAnchor(a, parts) {
			return errStorageAdmission
		}
	}
	if !storageAnchorsDisjoint(h.anchors) || !h.openStorageLock() {
		return errStorageAdmission
	}
	h.ready = true
	if !h.storageGuard() {
		return errStorageAdmission
	}
	return nil
}

func (h *nativeHeldStorageSources) openStorageAnchor(a *storageAnchor, parts []string) bool {
	if h.terminal.Load() {
		return false
	}
	fd, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	a.nodes = append(a.nodes, opened{fd: fd})
	if !h.inspectStorageNode(a, &a.nodes[0], false) {
		return false
	}
	for i, name := range parts {
		parent := &a.nodes[len(a.nodes)-1]
		var edge syscall.Stat_t
		if h.terminal.Load() || syscall.Fstatat(parent.fd, name, &edge, noFollowStat) != nil {
			return false
		}
		leaf := i == len(parts)-1
		fd, err = storageOpenAt(parent.fd, name, leaf)
		if err != nil {
			return false
		}
		// Register each original descriptor before inspecting it, including all
		// failed partial chains. There is no local deferred close or retry.
		a.nodes = append(a.nodes, opened{fd: fd, name: name})
		last := &a.nodes[len(a.nodes)-1]
		if !h.inspectStorageNode(a, last, leaf) || !sameStorageDirectory(edge, last.stat) {
			return false
		}
	}
	return true
}

// The only new openat variant is the fixed metadata-only final-directory mode.
// All ancestors remain readable directories; inaccessible traversal refuses.
func storageOpenAt(parent int, name string, pathOnly bool) (int, error) {
	if parent < 0 || name == "" || name == "." || name == ".." {
		return -1, errStorageAdmission
	}
	for i := range name {
		if name[i] == '/' || name[i] == 0 {
			return -1, errStorageAdmission
		}
	}
	p, err := syscall.BytePtrFromString(name)
	if err != nil {
		return -1, errStorageAdmission
	}
	flags := syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC | syscall.O_NONBLOCK
	if pathOnly {
		flags |= storagePathOnly
	}
	// #nosec G103 -- Fixed reviewed FreeBSD openat/O_PATH ABI, one validated NUL-terminated component, pointer conversion only inside Syscall6. See M2-catalog-observer-native-socket.md.
	fd, _, errno := syscall.Syscall6(syscall.SYS_OPENAT, uintptr(parent), uintptr(unsafe.Pointer(p)), uintptr(flags), 0, 0, 0)
	if errno != 0 {
		return -1, errStorageAdmission
	}
	return int(fd), nil
}

func storageFDFlags(fd int, pathOnly bool) bool {
	fdFlags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
	if errno != 0 || fdFlags&syscall.FD_CLOEXEC == 0 {
		return false
	}
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFL, 0)
	return errno == 0 && flags&syscall.O_ACCMODE == syscall.O_RDONLY && flags&syscall.O_NONBLOCK != 0 && (flags&storagePathOnly != 0) == pathOnly
}

func (h *nativeHeldStorageSources) inspectStorageNode(a *storageAnchor, o *opened, leaf bool) bool {
	if h.terminal.Load() || !storageFDFlags(o.fd, leaf) || syscall.Fstat(o.fd, &o.stat) != nil {
		return false
	}
	s := o.stat
	if s.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return false
	}
	if !leaf {
		if (s.Uid != 0 && s.Uid != a.uid) || s.Mode&07022 != 0 {
			return false
		}
		return inspectFS(o, func(acl nativeACL) bool { return aclSafe(acl, false) })
	}
	if s.Uid != a.uid {
		return false
	}
	if a.kind == "control" || a.kind == "socket" {
		if s.Gid != a.gid || s.Mode&07777 != 0750 {
			return false
		}
		return inspectFS(o, func(acl nativeACL) bool { return configACLSafe(acl, configDirectory) })
	}
	if s.Mode&07777 != 0700 {
		return false
	}
	return inspectFS(o, func(acl nativeACL) bool { return aclSafe(acl, true) })
}

// Directory entries legitimately change size/link count/times. Their retained
// identity/security/FS/ACL and every no-follow edge remain fixed. This is not a
// content read, cluster/WAL/tablespace observation or immutable-data claim.
func sameStorageDirectory(a, b syscall.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Uid == b.Uid && a.Gid == b.Gid && a.Mode == b.Mode && a.Flags == b.Flags
}

func storageAnchorsDisjoint(anchors [8]storageAnchor) bool {
	for i, a := range anchors {
		if len(a.nodes) < 2 {
			return false
		}
		leaf := a.nodes[len(a.nodes)-1].stat
		for j, b := range anchors {
			if i == j {
				continue
			}
			for _, node := range b.nodes {
				if leaf.Dev == node.stat.Dev && leaf.Ino == node.stat.Ino {
					return false
				}
			}
		}
	}
	return true
}

func (h *nativeHeldStorageSources) openStorageLock() bool {
	control := &h.anchors[0]
	parent := &control.nodes[len(control.nodes)-1]
	var edge syscall.Stat_t
	if h.terminal.Load() || syscall.Fstatat(parent.fd, "environment.lock", &edge, noFollowStat) != nil {
		return false
	}
	fd, err := openAt(parent.fd, "environment.lock", false)
	if err != nil {
		return false
	}
	h.lock, h.hasLock = opened{fd: fd, name: "environment.lock"}, true
	return h.inspectStorageLock(&h.lock) && sameControlStat(edge, h.lock.stat)
}

func (h *nativeHeldStorageSources) inspectStorageLock(o *opened) bool {
	if h.terminal.Load() || !storageFDFlags(o.fd, false) || syscall.Fstat(o.fd, &o.stat) != nil {
		return false
	}
	s := o.stat
	if s.Mode&syscall.S_IFMT != syscall.S_IFREG || s.Uid != 0 || s.Gid != h.operator || s.Mode&07777 != 0640 || s.Nlink != 1 || s.Size != 0 {
		return false
	}
	return inspectFS(o, func(acl nativeACL) bool { return configACLSafe(acl, configFile) })
}

func (h *nativeHeldStorageSources) storageGuard() bool {
	if h.terminal.Load() || h.invalid || !h.ready || !h.hasLock {
		return false
	}
	for i := range h.anchors {
		a := &h.anchors[i]
		for j, before := range a.nodes {
			after := opened{fd: before.fd}
			if !h.inspectStorageNode(a, &after, j == len(a.nodes)-1) || !sameStorageDirectory(before.stat, after.stat) || !sameFS(before.fs, after.fs) || !sameACL(before.acl, after.acl) {
				return false
			}
			var edge syscall.Stat_t
			if j > 0 && (syscall.Fstatat(a.nodes[j-1].fd, before.name, &edge, noFollowStat) != nil || !sameStorageDirectory(edge, before.stat)) {
				return false
			}
		}
	}
	after := opened{fd: h.lock.fd}
	if !h.inspectStorageLock(&after) || !sameControlStat(h.lock.stat, after.stat) || !sameFS(h.lock.fs, after.fs) || !sameACL(h.lock.acl, after.acl) {
		return false
	}
	control := h.anchors[0].nodes
	var edge syscall.Stat_t
	return !h.terminal.Load() && syscall.Fstatat(control[len(control)-1].fd, "environment.lock", &edge, noFollowStat) == nil && sameControlStat(edge, h.lock.stat) && storageAnchorsDisjoint(h.anchors)
}

func (h *nativeHeldStorageSources) acquireEnvironmentLock() (result error) {
	h.operation.Lock()
	defer h.operation.Unlock()
	defer func() {
		if result != nil {
			h.invalid = true
		}
	}()
	if h.lockTried || !h.storageGuard() {
		return errStorageAdmission
	}
	h.lockTried = true
	err := syscall.Flock(h.lock.fd, syscall.LOCK_EX|syscall.LOCK_NB)
	if err == syscall.EWOULDBLOCK || err == syscall.EAGAIN {
		return errStorageBusy
	}
	if err != nil {
		return errStorageAdmission
	}
	h.locked = true // Retain ownership even if the post-acquisition guard fails.
	if !h.storageGuard() {
		return errStorageAdmission
	}
	return nil
}

func (h *nativeHeldStorageSources) revalidate() error {
	h.operation.Lock()
	defer h.operation.Unlock()
	if !h.locked || !h.storageGuard() {
		h.invalid = true
		return errStorageAdmission
	}
	return nil
}

func (h *nativeHeldStorageSources) close() error {
	h.closeOnce.Do(func() {
		h.terminal.Store(true)
		h.operation.Lock()
		defer h.operation.Unlock()
		for i := len(h.anchors) - 1; i >= 0; i-- {
			for j := len(h.anchors[i].nodes) - 1; j >= 0; j-- {
				if syscall.Close(h.anchors[i].nodes[j].fd) != nil {
					h.closeErr = errIdentityLifetimeShutdown
				}
			}
		}
		// Any earlier unconfirmed close retains the original lock FD, whether
		// flock succeeded or acquisition failed. No unlock/reopen/retry exists.
		if h.closeErr == nil && h.hasLock {
			if syscall.Close(h.lock.fd) != nil {
				h.closeErr = errIdentityLifetimeShutdown
			}
		}
		if h.closeErr != nil {
			retainIdentityShutdown(h)
			return
		}
		h.anchors = [8]storageAnchor{}
		h.hasLock = false
		h.locked = false
	})
	return h.closeErr
}
