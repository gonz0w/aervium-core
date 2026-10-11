// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"syscall"

	"github.com/gonz0w/aervium-core/internal/localidentity"
)

const maxIdentityBinaryBytes = 8388608

// Failed construction cannot return a handle whose Close could report the
// release outcome. Keep unconfirmed cleanup distinct for the private owner.
var errIdentitySourceRelease = errors.New("identity source custody release unconfirmed")

// IdentitySources owns isolated read-only registry/helper descriptors. It has
// no kernel/libc agreement or operation authority. Value copies share one
// private lifetime; closing/invalidation of any copy affects every copy.
type IdentitySources struct{ state *identitySourceState }
type identitySourceState struct {
	mu         sync.Mutex
	chains     [5]identityChain
	inventory  localidentity.Inventory
	helper     [32]byte
	active     bool
	closed     bool
	releaseErr error
}
type identityChain struct {
	nodes []opened
	file  *os.File
}

func (IdentitySources) String() string     { return "[identity source custody redacted]" }
func (s IdentitySources) GoString() string { return s.String() }

// OpenIdentitySources inspects fixed public files and the fixed base helper.
// No path override, account lookup, child process or privileged database read
// is supported. The eventual identity admission must separately bind config,
// kernel credentials, complete libc observations and retained lifetime guards.
func OpenIdentitySources() (*IdentitySources, error) {
	return openIdentitySources([5]string{"/etc/passwd", "/etc/group", "/etc/nsswitch.conf", "/etc/pwd.db", "/usr/bin/getent"}, nil)
}

// Paths/barriers/state access are private disposable-fixture seams, never
// operator options. Production always passes a nil hook.
func openIdentitySources(paths [5]string, hook func(*identitySourceState, int, string)) (result *IdentitySources, err error) {
	release, e := syscall.Sysctl("kern.osrelease")
	if e != nil || !(release == "15.1-RELEASE" || strings.HasPrefix(release, "15.1-RELEASE-p")) {
		return nil, ErrIdentitySourcesUnsupported
	}
	s := &identitySourceState{}
	defer func() {
		if result == nil {
			if s.release() != nil {
				err = errIdentitySourceRelease
			}
		}
	}()
	for index, path := range paths {
		if !s.openChain(index, path, hook) {
			return nil, ErrIdentitySources
		}
	}
	if hook != nil {
		hook(s, -1, "before-read")
	}
	inventory, e := localidentity.Read(s.chains[0].file, s.chains[1].file, s.chains[2].file)
	if e != nil {
		return nil, ErrIdentitySources
	}
	s.inventory = *inventory
	// pwd.db is metadata-only: its descriptor is never read or hashed.
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(s.chains[4].file, maxIdentityBinaryBytes+1))
	if e != nil || n != s.chains[4].nodes[len(s.chains[4].nodes)-1].stat.Size || n > maxIdentityBinaryBytes {
		return nil, ErrIdentitySources
	}
	copy(s.helper[:], h.Sum(nil))
	if hook != nil {
		hook(s, -1, "after-read")
	}
	if !s.unchanged() {
		return nil, ErrIdentitySources
	}
	s.active = true
	return &IdentitySources{state: s}, nil
}

func (s *identitySourceState) openChain(index int, path string, hook func(*identitySourceState, int, string)) bool {
	parts, ok := components(path)
	if !ok {
		return false
	}
	chain := &s.chains[index]
	fd, e := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if e != nil {
		return false
	}
	chain.nodes = append(chain.nodes, opened{fd: fd})
	if !inspectIdentity(&chain.nodes[0], -1) {
		return false
	}
	for _, name := range parts[:len(parts)-1] {
		fd, e = openAt(chain.nodes[len(chain.nodes)-1].fd, name, true)
		if e != nil {
			return false
		}
		chain.nodes = append(chain.nodes, opened{fd: fd, name: name})
		if !inspectIdentity(&chain.nodes[len(chain.nodes)-1], -1) {
			return false
		}
	}
	parent := chain.nodes[len(chain.nodes)-1]
	name := parts[len(parts)-1]
	var entry syscall.Stat_t
	if syscall.Fstatat(parent.fd, name, &entry, noFollowStat) != nil {
		return false
	}
	if hook != nil {
		hook(s, index, "before-open")
	}
	fd, e = openAt(parent.fd, name, false)
	if e != nil {
		return false
	}
	// Give the retained file sole ownership of the leaf FD. Ancestors remain
	// raw descriptors; release never closes a leaf descriptor twice.
	chain.file = os.NewFile(uintptr(fd), "identity-source")
	if chain.file == nil {
		_ = syscall.Close(fd)
		return false
	}
	chain.nodes = append(chain.nodes, opened{fd: fd, name: name})
	leaf := &chain.nodes[len(chain.nodes)-1]
	return inspectIdentity(leaf, index) && sameStat(entry, leaf.stat)
}

func inspectIdentity(o *opened, kind int) bool {
	if kind == -1 {
		return inspectConfig(o, configAncestor)
	}
	if kind < 0 || kind > 4 || syscall.Fstat(o.fd, &o.stat) != nil {
		return false
	}
	s := o.stat
	limit := int64(localidentity.MaxBytes)
	mode := uint16(0644)
	if kind >= 3 {
		limit = maxIdentityBinaryBytes
	}
	if kind == 4 {
		mode = 0555
	}
	if s.Uid != 0 || s.Gid != 0 || s.Mode&syscall.S_IFMT != syscall.S_IFREG || s.Mode&07777 != mode || s.Nlink != 1 || s.Size < 1 || s.Size > limit {
		return false
	}
	return inspectFS(o, func(a nativeACL) bool { return identityACLSafe(a, kind == 4) })
}

func identityACLSafe(a nativeACL, executable bool) bool {
	if !aclSafe(a, false) {
		return false
	}
	if !executable {
		for i := 1; i < 3; i++ {
			if a.Entries[i].Perm&0x1 != 0 {
				return false
			}
		}
	}
	return true
}

func (s *identitySourceState) unchanged() bool {
	for index, chain := range s.chains {
		if chain.file == nil || len(chain.nodes) < 2 {
			return false
		}
		for i, before := range chain.nodes {
			kind := -1
			if i == len(chain.nodes)-1 {
				kind = index
			}
			after := opened{fd: before.fd}
			if !inspectIdentity(&after, kind) || !sameStat(before.stat, after.stat) || !sameFS(before.fs, after.fs) || !sameACL(before.acl, after.acl) {
				return false
			}
			if i > 0 {
				var entry syscall.Stat_t
				if syscall.Fstatat(chain.nodes[i-1].fd, before.name, &entry, noFollowStat) != nil || !sameStat(entry, before.stat) {
					return false
				}
			}
		}
	}
	return true
}

// release attempts every close exactly once even when another close fails.
// Marking the shared state closed first prevents reuse/repair through copies.
func (s *identitySourceState) release() error {
	s.active = false
	if s.closed {
		return s.releaseErr
	}
	s.closed = true
	for index := len(s.chains) - 1; index >= 0; index-- {
		chain := &s.chains[index]
		last := len(chain.nodes) - 1
		if chain.file != nil {
			if chain.file.Close() != nil {
				s.releaseErr = ErrIdentitySources
			}
			last--
		}
		for i := last; i >= 0; i-- {
			if syscall.Close(chain.nodes[i].fd) != nil {
				s.releaseErr = ErrIdentitySources
			}
		}
	}
	s.inventory = localidentity.Inventory{}
	s.helper = [32]byte{}
	return s.releaseErr
}

func (s *identitySourceState) validate() bool {
	if !s.active || s.closed {
		return false
	}
	if !s.unchanged() {
		_ = s.release()
		return false
	}
	return true
}

// Revalidate checks every retained descriptor, filesystem, ACL and walked edge.
// A failure invalidates and closes the shared lifetime; it never retries.
func (h *IdentitySources) Revalidate() error {
	if h == nil || h.state == nil {
		return ErrIdentitySources
	}
	s := h.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.validate() {
		return ErrIdentitySources
	}
	return nil
}

// Inventory returns a detached copy after revalidation; replacing that whole
// value cannot change the privately retained immutable parsed inventory.
func (h *IdentitySources) Inventory() (*localidentity.Inventory, error) {
	if h == nil || h.state == nil {
		return nil, ErrIdentitySources
	}
	s := h.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.validate() {
		return nil, ErrIdentitySources
	}
	inventory := s.inventory
	return &inventory, nil
}

func (h *IdentitySources) HelperSHA256() ([32]byte, error) {
	if h == nil || h.state == nil {
		return [32]byte{}, ErrIdentitySources
	}
	s := h.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.validate() {
		return [32]byte{}, ErrIdentitySources
	}
	return s.helper, nil
}

// Close ends this shared descriptor lifetime; repeated Close is harmless.
// A close failure suppresses further results and is cached across every copy;
// subsequent calls return the same fixed error without touching descriptors.
func (h *IdentitySources) Close() error {
	if h == nil || h.state == nil {
		return ErrIdentitySources
	}
	s := h.state
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.release()
}
