// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package keycustody

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
)

type nativeDatabaseSources struct {
	values                     durableconfig.Values
	valid                      bool
	ctx                        context.Context
	attemptDeadline            time.Time
	chains                     [2][]opened // fixed executable, configured socket
	digest                     [32]byte
	attempted, closed, invalid bool
	socketParent               int
	closeOnce                  sync.Once
	closeErr                   error
}

func newDatabaseSources(config *durableconfig.Config) databaseSources {
	v, e := config.Values()
	return &nativeDatabaseSources{values: v, valid: e == nil}
}
func (h *nativeDatabaseSources) open(ctx context.Context) (result error) {
	defer func() {
		if result != nil {
			h.invalid = true
		}
	}()
	if h.attempted || h.closed || h.invalid || !h.valid || ctx == nil || ctx.Err() != nil {
		return errIdentityOwner
	}
	h.attempted = true
	h.ctx = ctx
	var deadlineErr error
	h.attemptDeadline, deadlineErr = databaseAttemptDeadline(ctx, time.Now())
	if deadlineErr != nil || !heldControlProfile() || !h.live() {
		return errIdentityOwner
	}
	b, e := hex.DecodeString(databaseWorkerSHA256)
	if e != nil || len(b) != 32 {
		return errIdentityOwner
	}
	copy(h.digest[:], b)
	if h.digest == ([32]byte{}) {
		return errIdentityOwner
	}
	paths := [2]string{databaseWorkerPath, h.values.Database.SocketDir + "/.s.PGSQL." + strconv.Itoa(int(h.values.Database.Port))}
	for which, path := range paths {
		parts, ok := components(path)
		if !ok {
			return errIdentityOwner
		}
		if which == 1 {
			h.socketParent = len(parts) - 1
		}
		fd, e := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
		if e != nil {
			return errIdentityOwner
		}
		h.chains[which] = append(h.chains[which], opened{fd: fd})
		if !h.inspect(which, 0, false) {
			return errIdentityOwner
		}
		for i, name := range parts {
			chain := h.chains[which]
			parent := chain[len(chain)-1]
			var edge syscall.Stat_t
			if ctx.Err() != nil || syscall.Fstatat(parent.fd, name, &edge, noFollowStat) != nil {
				return errIdentityOwner
			}
			leaf := i == len(parts)-1
			if which == 1 && leaf {
				fd, e = databaseSocketOpenAt(parent.fd, name)
			} else {
				fd, e = openAt(parent.fd, name, !leaf)
			}
			if e != nil {
				return errIdentityOwner
			}
			h.chains[which] = append(h.chains[which], opened{fd: fd, name: name})
			index := len(h.chains[which]) - 1
			if !h.inspect(which, index, leaf) || !h.sameNode(which, index, edge, h.chains[which][index].stat) {
				return errIdentityOwner
			}
		}
	}
	return h.revalidateOriginal()
}

// Use the already reviewed O_PATH openat helper with a validated final socket
// component, without O_DIRECTORY. No socket contents or descriptor inheritance.
func databaseSocketOpenAt(parent int, name string) (int, error) {
	if parent < 0 {
		return -1, errIdentityOwner
	}
	parts, ok := components("/" + name)
	if !ok || len(parts) != 1 {
		return -1, errIdentityOwner
	}
	p, e := syscall.BytePtrFromString(name)
	if e != nil {
		return -1, errIdentityOwner
	}
	flags := storagePathOnly | syscall.O_NOFOLLOW | syscall.O_CLOEXEC | syscall.O_NONBLOCK
	// #nosec G103 -- Fixed reviewed FreeBSD openat/O_PATH ABI and one validated component; see M2-catalog-observer-native-socket.md. Pointer remains live within synchronous syscall.
	fd, _, errno := syscall.Syscall6(syscall.SYS_OPENAT, uintptr(parent), uintptr(unsafe.Pointer(p)), uintptr(flags), 0, 0, 0)
	if errno != 0 {
		return -1, errIdentityOwner
	}
	return int(fd), nil
}

func (h *nativeDatabaseSources) inspect(which, index int, leaf bool) bool {
	if !h.live() {
		return false
	}
	o := &h.chains[which][index]
	if !storageFDFlags(o.fd, which == 1 && leaf) || syscall.Fstat(o.fd, &o.stat) != nil {
		return false
	}
	s := o.stat
	if s.Flags != 0 {
		return false
	}
	if leaf {
		if which == 0 {
			if s.Mode&syscall.S_IFMT != syscall.S_IFREG || s.Uid != 0 || s.Gid != 0 || s.Mode&07777 != 0755 || s.Nlink != 1 || s.Size < 1 || s.Size > 64*1024*1024 {
				return false
			}
			return inspectFS(o, func(a nativeACL) bool { return aclSafe(a, false) })
		}
		if s.Mode&syscall.S_IFMT != syscall.S_IFSOCK || s.Uid != h.values.Owners.PostgresUID || s.Gid != h.values.Owners.SocketGID || s.Mode&07777 != 0770 || s.Nlink != 1 {
			return false
		}
		return inspectFS(o, databaseSocketACL)
	}
	if s.Mode&syscall.S_IFMT != syscall.S_IFDIR || s.Mode&07022 != 0 {
		return false
	}
	if which == 1 && index == h.socketParent {
		if s.Uid != h.values.Owners.PostgresUID || s.Gid != h.values.Owners.SocketGID || s.Mode&07777 != 0750 {
			return false
		}
		return inspectFS(o, func(a nativeACL) bool { return configACLSafe(a, configDirectory) })
	}
	// The immediate socket parent has its independently configured postgres
	// owner/group profile. Earlier ancestors permit root or that trusted owner.
	socketParent := which == 1 && index > 0
	if socketParent {
		if s.Uid != 0 && s.Uid != h.values.Owners.PostgresUID {
			return false
		}
		// Exact final parent is checked after the complete chain is retained.
	} else if s.Uid != 0 || s.Gid != 0 {
		return false
	}
	return inspectFS(o, func(a nativeACL) bool { return aclSafe(a, false) })
}
func (h *nativeDatabaseSources) sameNode(which, index int, a, b syscall.Stat_t) bool {
	if a.Mode&syscall.S_IFMT == syscall.S_IFDIR {
		return sameStorageDirectory(a, b)
	}
	return sameControlStat(a, b)
}

func databaseSocketACL(a nativeACL) bool {
	if a.MaxCount != 254 || a.Count != 3 || a.Spare != ([4]int32{}) {
		return false
	}
	const all = uint32(0xffff &^ 0x6)
	const metadata = uint32(0x40 | 0x200 | 0x1000 | 0x8000)
	for i, tag := range [3]uint32{1, 4, 0x40} {
		e := a.Entries[i]
		if e.Tag != tag || e.ID != aclUndefinedID || e.Type != 0x100 || e.Flags != 0 || e.Perm & ^all != 0 {
			return false
		}
		if i == 1 && (e.Perm & ^(metadata|0x39) != 0 || e.Perm&0x39 != 0x39) {
			return false
		}
		if i == 2 && e.Perm & ^metadata != 0 {
			return false
		}
	}
	return true
}

func (h *nativeDatabaseSources) live() bool {
	return !h.closed && !h.invalid && databaseAttemptLive(h.ctx, h.attemptDeadline, time.Now())
}
func (h *nativeDatabaseSources) revalidate() error {
	if h.closed || h.invalid || !h.attempted {
		return errIdentityOwner
	}
	var err error
	h.attemptDeadline, err = databaseAttemptDeadline(h.ctx, time.Now())
	if err != nil {
		h.invalid = true
		return errIdentityOwner
	}
	return h.revalidateOriginal()
}
func (h *nativeDatabaseSources) revalidateOriginal() (result error) {
	defer func() {
		if result != nil {
			h.invalid = true
		}
	}()
	if h.closed || h.invalid || !h.attempted || h.ctx == nil || !h.live() {
		return errIdentityOwner
	}
	for which, chain := range h.chains {
		if len(chain) < 2 {
			return errIdentityOwner
		}
		for i, before := range chain {
			if !h.inspect(which, i, i == len(chain)-1) {
				return errIdentityOwner
			}
			after := h.chains[which][i]
			if !h.sameNode(which, i, before.stat, after.stat) || !sameFS(before.fs, after.fs) || !sameACL(before.acl, after.acl) {
				return errIdentityOwner
			}
			if i > 0 {
				var edge syscall.Stat_t
				if syscall.Fstatat(chain[i-1].fd, before.name, &edge, noFollowStat) != nil || !h.sameNode(which, i, before.stat, edge) {
					return errIdentityOwner
				}
			}
		}
	}
	socket := h.chains[1]
	parent := socket[len(socket)-2]
	if parent.stat.Uid != h.values.Owners.PostgresUID || parent.stat.Gid != h.values.Owners.SocketGID || parent.stat.Mode&07777 != 0750 {
		return errIdentityOwner
	}
	// Hash original executable bytes before/after every handoff; path lookup
	// and an old build receipt cannot substitute another installed image.
	file := h.chains[0][len(h.chains[0])-1]
	sum := sha256.New()
	var buf [65536]byte
	for offset := int64(0); offset < file.stat.Size; {
		if !h.live() {
			return errIdentityOwner
		}
		wanted := min(int64(len(buf)), file.stat.Size-offset)
		n, e := syscall.Pread(file.fd, buf[:int(wanted)], offset)
		if e != nil || n != int(wanted) {
			return errIdentityOwner
		}
		_, _ = sum.Write(buf[:n])
		offset += int64(n)
	}
	var end [1]byte
	n, e := syscall.Pread(file.fd, end[:], file.stat.Size)
	if e != nil || n != 0 {
		return errIdentityOwner
	}
	var actual [32]byte
	copy(actual[:], sum.Sum(nil))
	if actual != h.digest || !h.live() {
		return errIdentityOwner
	}
	before := file.stat
	if !h.live() || syscall.Fstat(file.fd, &file.stat) != nil || !sameControlStat(before, file.stat) || !h.live() {
		return errIdentityOwner
	}
	return nil
}

func (h *nativeDatabaseSources) close() error {
	h.closeOnce.Do(func() {
		h.closed = true
		for which := len(h.chains) - 1; which >= 0; which-- {
			for i := len(h.chains[which]) - 1; i >= 0; i-- {
				if syscall.Close(h.chains[which][i].fd) != nil {
					h.closeErr = errIdentityLifetimeShutdown
				}
			}
		}
		if h.closeErr != nil {
			retainIdentityShutdown(h)
			return
		}
		h.chains = [2][]opened{}
	})
	return h.closeErr
}
