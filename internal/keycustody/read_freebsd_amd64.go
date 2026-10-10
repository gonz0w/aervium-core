// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"os"
	"strings"
	"syscall"
	"unsafe"

	"github.com/gonz0w/aervium-core/internal/secretformat"
)

const (
	noFollowStat   = 0x200 // FreeBSD AT_SYMLINK_NOFOLLOW
	mountLocal     = 0x1000
	mountPOSIXACL  = 0x08000000
	mountNFS4ACL   = 0x10
	mountUnion     = 0x20
	aclUndefinedID = ^uint32(0)
)

// FreeBSD 15.1 sys/sys/acl.h kernel ABI (not libc's opaque acl_t): 4088 bytes.
// Native tests compare every size/offset against the installed C headers.
type aclEntry struct {
	Tag   uint32
	ID    uint32
	Perm  uint32
	Type  uint16
	Flags uint16
}

type nativeACL struct {
	MaxCount uint32
	Count    uint32
	Spare    [4]int32
	Entries  [254]aclEntry
}

type opened struct {
	fd   int
	stat syscall.Stat_t
	fs   syscall.Statfs_t
	acl  nativeACL
	name string
}

// ReadKeyFile validates the v1 ring on an inspected descriptor, then revalidates
// its metadata and every walked edge. Initial qualification is FreeBSD/amd64,
// local UFS without ACLs or ZFS with the constrained three-role ACL below.
// The caller must separately establish locked database/backup/export/profile
// target separation before consuming the ring. This is not startup admission.
func ReadKeyFile(path string, expectedUID uint32) (*secretformat.KeyRing, error) {
	return readKeyFile(path, expectedUID, nil)
}

// The hook is an unexported component-test seam, not an operator fault API.
func readKeyFile(path string, uid uint32, hook func(string)) (ring *secretformat.KeyRing, err error) {
	parts, ok := components(path)
	if !ok {
		return nil, ErrAdmission
	}
	release, e := syscall.Sysctl("kern.osrelease")
	if e != nil || !(release == "15.1-RELEASE" || strings.HasPrefix(release, "15.1-RELEASE-p")) {
		return nil, ErrUnsupported
	}
	var nodes []opened
	var file *os.File
	defer func() {
		if file != nil && file.Close() != nil {
			ring = nil
			err = ErrAdmission
		}
		for i := len(nodes) - 1; i >= 0; i-- {
			if syscall.Close(nodes[i].fd) != nil {
				ring = nil
				err = ErrAdmission
			}
		}
	}()
	fd, e := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, ErrAdmission
	}
	nodes = append(nodes, opened{fd: fd})
	if !inspect(&nodes[0], uid, false, false) {
		return nil, ErrAdmission
	}
	for _, name := range parts[:len(parts)-1] {
		fd, e = openAt(nodes[len(nodes)-1].fd, name, true)
		if e != nil {
			return nil, ErrAdmission
		}
		nodes = append(nodes, opened{fd: fd, name: name})
		if !inspect(&nodes[len(nodes)-1], uid, false, false) {
			return nil, ErrAdmission
		}
	}
	parent := &nodes[len(nodes)-1]
	if parent.stat.Uid != uid || parent.stat.Mode&07777 != 0700 {
		return nil, ErrAdmission
	}
	if parent.acl.Count != 0 && !aclSafe(parent.acl, true) {
		return nil, ErrAdmission
	}
	name := parts[len(parts)-1]
	var entry syscall.Stat_t
	if syscall.Fstatat(parent.fd, name, &entry, noFollowStat) != nil {
		return nil, ErrAdmission
	}
	if hook != nil {
		hook("before-open")
	}
	fd, e = openAt(parent.fd, name, false)
	if e != nil {
		return nil, ErrAdmission
	}
	file = os.NewFile(uintptr(fd), "wrapping-key")
	if file == nil {
		_ = syscall.Close(fd)
		return nil, ErrAdmission
	}
	key := opened{fd: fd}
	if !inspect(&key, uid, true, true) || !sameStat(entry, key.stat) {
		return nil, ErrAdmission
	}
	if hook != nil {
		hook("before-read")
	}
	ring, e = secretformat.ReadKeyRing(file)
	if e != nil {
		return nil, ErrAdmission
	}
	if hook != nil {
		hook("after-read")
	}
	if !unchanged(key, uid, true, true) {
		return nil, ErrAdmission
	}
	if syscall.Fstatat(parent.fd, name, &entry, noFollowStat) != nil || !sameStat(entry, key.stat) {
		return nil, ErrAdmission
	}
	for i := len(nodes) - 1; i >= 0; i-- {
		if !unchanged(nodes[i], uid, false, i == len(nodes)-1) {
			return nil, ErrAdmission
		}
		if i > 0 {
			if syscall.Fstatat(nodes[i-1].fd, nodes[i].name, &entry, noFollowStat) != nil || !sameStat(entry, nodes[i].stat) {
				return nil, ErrAdmission
			}
		}
	}
	return ring, nil
}

// Fixed flags, zero creation mode and a single validated component. The pointer
// conversion remains inside Syscall6, following Go's pinned openat wrapper.
func openAt(parent int, name string, directory bool) (int, error) {
	if parent < 0 || name == "" || name == "." || name == ".." {
		return -1, ErrAdmission
	}
	for i := range name {
		if name[i] == '/' || name[i] == 0 {
			return -1, ErrAdmission
		}
	}
	p, err := syscall.BytePtrFromString(name)
	if err != nil {
		return -1, ErrAdmission
	}
	flags := syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC | syscall.O_NONBLOCK
	if directory {
		flags |= syscall.O_DIRECTORY
	}
	// #nosec G103 -- Audited fixed openat ABI; one NUL-terminated component, pointer conversion only in the syscall expression. See M2-key-custody-components.md.
	fd, _, errno := syscall.Syscall6(syscall.SYS_OPENAT, uintptr(parent), uintptr(unsafe.Pointer(p)), uintptr(flags), 0, 0, 0)
	if errno != 0 {
		return -1, ErrAdmission
	}
	return int(fd), nil
}

func sameStat(a, b syscall.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Uid == b.Uid && a.Gid == b.Gid && a.Mode == b.Mode && a.Nlink == b.Nlink && a.Size == b.Size && a.Mtimespec == b.Mtimespec && a.Ctimespec == b.Ctimespec
}

func sameFS(a, b syscall.Statfs_t) bool {
	return a.Version == b.Version && a.Type == b.Type && a.Flags == b.Flags && a.Fsid == b.Fsid && a.Fstypename == b.Fstypename
}

func unchanged(before opened, uid uint32, regular, private bool) bool {
	after := opened{fd: before.fd}
	return inspect(&after, uid, regular, private) && sameStat(before.stat, after.stat) && sameFS(before.fs, after.fs) && sameACL(before.acl, after.acl)
}

func sameACL(a, b nativeACL) bool {
	if a.MaxCount != b.MaxCount || a.Count != b.Count || a.Spare != b.Spare || a.Count > 3 {
		return false
	}
	for i := uint32(0); i < a.Count; i++ {
		if a.Entries[i] != b.Entries[i] {
			return false
		}
	}
	return true
}

func inspect(o *opened, uid uint32, regular, private bool) bool {
	if syscall.Fstat(o.fd, &o.stat) != nil {
		return false
	}
	s := o.stat
	if regular {
		if s.Mode&syscall.S_IFMT != syscall.S_IFREG || s.Uid != uid || s.Mode&07777 != 0600 || s.Nlink != 1 || s.Size < 1 || s.Size > secretformat.MaxKeyRingBytes {
			return false
		}
	} else {
		if s.Mode&syscall.S_IFMT != syscall.S_IFDIR || (s.Uid != 0 && s.Uid != uid) || s.Mode&07022 != 0 {
			return false
		}
		if private && (s.Uid != uid || s.Mode&07777 != 0700) {
			return false
		}
	}
	return inspectFS(o, func(a nativeACL) bool { return aclSafe(a, private) })
}

// The filesystem/ABI reader is shared; each object retains its own ACL policy.
func inspectFS(o *opened, admitACL func(nativeACL) bool) bool {
	if syscall.Fstatfs(o.fd, &o.fs) != nil || o.fs.Version != 0x20140518 || o.fs.Flags&mountLocal == 0 || o.fs.Flags&mountUnion != 0 {
		return false
	}
	switch o.fs.Fstypename {
	case [16]int8{'u', 'f', 's'}:
		// Only ACL-disabled UFS is admitted by this first native profile.
		return o.fs.Flags&(mountPOSIXACL|mountNFS4ACL) == 0
	case [16]int8{'z', 'f', 's'}:
		if o.fs.Flags&mountNFS4ACL == 0 || o.fs.Flags&mountPOSIXACL != 0 {
			return false
		}
		o.acl.MaxCount = 254
		// #nosec G103 -- Audited FreeBSD 15.1 kernel ACL ABI; initialized fixed 4088-byte buffer, native C size/offset and descriptor tests. See M2-key-custody-components.md.
		_, _, errno := syscall.Syscall(syscall.SYS___ACL_GET_FD, uintptr(o.fd), 4, uintptr(unsafe.Pointer(&o.acl)))
		return errno == 0 && admitACL(o.acl)
	default:
		return false
	}
}

// Conservative ZFS profile: exactly owner@, group@, everyone@ ALLOW entries,
// undefined qualifiers, no inheritance/audit/deny/named principals. Non-owner
// mutation rights always reject; private files/directories also reject data
// read/search. Metadata read rights alone do not expose file contents.
func aclSafe(a nativeACL, private bool) bool {
	if a.MaxCount != 254 || a.Count != 3 || a.Spare != ([4]int32{}) {
		return false
	}
	tags := [3]uint32{1, 4, 0x40}
	const all = uint32(0xffff &^ 0x6) // NFSv4 FULL_SET: POSIX READ/WRITE bits excluded.
	const metadata = uint32(0x40 | 0x200 | 0x1000 | 0x8000)
	const publicRead = uint32(0x8 | 0x1)
	for i, tag := range tags {
		e := a.Entries[i]
		if e.Tag != tag || e.ID != aclUndefinedID || e.Type != 0x100 || e.Flags != 0 || e.Perm & ^all != 0 {
			return false
		}
		if i > 0 {
			allowed := metadata
			if !private {
				allowed |= publicRead
			}
			if e.Perm & ^allowed != 0 {
				return false
			}
		}
	}
	return true
}
