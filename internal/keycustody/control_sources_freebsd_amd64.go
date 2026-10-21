// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"crypto/sha256"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
	"github.com/gonz0w/aervium-core/internal/secretformat"
)

// This holder has no public key/config accessor or caller-supplied operations.
// The enclosing owner roots it before its first open and joins each operation
// before release. A blocked syscall is not made interruptible by cancellation.
type nativeHeldControlSources struct {
	operation sync.Mutex
	terminal  atomic.Bool
	closeOnce sync.Once
	closeErr  error
	config    *heldControlFile
	key       *heldControlFile
	values    durableconfig.Values
	ring      *secretformat.KeyRing
}

type heldControlFile struct {
	nodes   []opened // Original directory descriptors, including the root.
	leaf    opened
	hasLeaf bool
	file    *os.File // Sole owner of leaf.fd once os.NewFile succeeds.
	limit   int
	digest  [sha256.Size]byte
	ready   bool
	config  bool
	uid     uint32
}

// Construction is effect-free, including on unsupported FreeBSD releases.
func newHeldControlSources() heldControlSources { return &nativeHeldControlSources{} }

func heldControlProfile() bool {
	release, err := syscall.Sysctl("kern.osrelease")
	return err == nil && (release == "15.1-RELEASE" || strings.HasPrefix(release, "15.1-RELEASE-p"))
}

func (h *nativeHeldControlSources) openConfig(path string) (*durableconfig.Config, error) {
	h.operation.Lock()
	defer h.operation.Unlock()
	parts, ok := components(path)
	if h.terminal.Load() || h.config != nil || !ok || len(parts) < 2 || parts[len(parts)-1] != "config-v1.json" {
		return nil, ErrConfigAdmission
	}
	if !heldControlProfile() {
		return nil, ErrConfigUnsupported
	}
	// Assign BEFORE opening: even unsuccessful construction remains owned.
	s := &heldControlFile{config: true, limit: durableconfig.MaxBytes}
	h.config = s
	if !h.openControlChain(s, parts) {
		return nil, ErrConfigAdmission
	}
	b, ok := h.controlBytes(s)
	if !ok {
		return nil, ErrConfigAdmission
	}
	config, err := durableconfig.Parse(b)
	if err != nil {
		return nil, ErrConfigAdmission
	}
	values, err := config.Values()
	expected, _, pathErr := config.ControlFiles()
	if err != nil || pathErr != nil || expected != path || values.Owners.OperatorGID != s.leaf.stat.Gid || !h.controlGuard(s) {
		return nil, ErrConfigAdmission
	}
	h.values = values // Detached strings/scalars; no caller-owned Config pointer.
	s.digest, s.ready = sha256.Sum256(b), true
	result := *config
	return &result, nil
}

func (h *nativeHeldControlSources) openKey(path string, uid uint32) error {
	h.operation.Lock()
	defer h.operation.Unlock()
	parts, ok := components(path)
	if h.terminal.Load() || h.key != nil || !ok || uid == 0 || h.config == nil || !h.config.ready || path != h.values.Paths.KeyFile || uid != h.values.Owners.WriterUID || !h.controlContents(h.config) {
		return ErrAdmission
	}
	if !heldControlProfile() {
		return ErrUnsupported
	}
	s := &heldControlFile{limit: secretformat.MaxKeyRingBytes, uid: uid}
	h.key = s
	if !h.openControlChain(s, parts) {
		return ErrAdmission
	}
	b, ok := h.controlBytes(s)
	if !ok {
		return ErrAdmission
	}
	ring, err := secretformat.ParseKeyRing(b)
	if err != nil {
		return ErrAdmission
	}
	s.digest, s.ready = sha256.Sum256(b), true
	h.ring = ring // Private custody only: never returned or used as admission.
	if !h.revalidateLocked() {
		return ErrAdmission
	}
	return nil
}

// Every successful open is registered before the first inspecting operation.
// The fixed flags/policies are shared with the admitted isolated readers.
func (h *nativeHeldControlSources) openControlChain(s *heldControlFile, parts []string) bool {
	if h.terminal.Load() {
		return false
	}
	fd, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	s.nodes = append(s.nodes, opened{fd: fd})
	if !h.inspectControl(s, &s.nodes[0], false, false) {
		return false
	}
	for i, name := range parts[:len(parts)-1] {
		if h.terminal.Load() {
			return false
		}
		fd, err = openAt(s.nodes[len(s.nodes)-1].fd, name, true)
		if err != nil {
			return false
		}
		s.nodes = append(s.nodes, opened{fd: fd, name: name})
		if !h.inspectControl(s, &s.nodes[len(s.nodes)-1], false, i == len(parts)-2) {
			return false
		}
	}
	parent := &s.nodes[len(s.nodes)-1]
	name := parts[len(parts)-1]
	var entry syscall.Stat_t
	if h.terminal.Load() || syscall.Fstatat(parent.fd, name, &entry, noFollowStat) != nil {
		return false
	}
	fd, err = openAt(parent.fd, name, false)
	if err != nil {
		return false
	}
	s.leaf, s.hasLeaf = opened{fd: fd, name: name}, true
	s.file = os.NewFile(uintptr(fd), "held-control")
	if s.file == nil || !h.inspectControl(s, &s.leaf, true, true) || !sameControlStat(entry, s.leaf.stat) {
		return false
	}
	return !s.config || s.leaf.stat.Gid == parent.stat.Gid
}

func (h *nativeHeldControlSources) inspectControl(s *heldControlFile, o *opened, leaf, parent bool) bool {
	if h.terminal.Load() {
		return false
	}
	if s.config {
		kind := configAncestor
		if leaf {
			kind = configFile
		} else if parent {
			kind = configDirectory
		}
		return inspectConfig(o, kind)
	}
	return inspect(o, s.uid, leaf, parent)
}

func sameControlStat(a, b syscall.Stat_t) bool {
	return sameStat(a, b) && a.Flags == b.Flags
}

func (h *nativeHeldControlSources) controlGuard(s *heldControlFile) bool {
	if h.terminal.Load() || s == nil || len(s.nodes) == 0 || !s.hasLeaf || s.file == nil {
		return false
	}
	after := opened{fd: s.leaf.fd}
	if !h.inspectControl(s, &after, true, true) || !sameControlStat(s.leaf.stat, after.stat) || !sameFS(s.leaf.fs, after.fs) || !sameACL(s.leaf.acl, after.acl) {
		return false
	}
	var entry syscall.Stat_t
	if syscall.Fstatat(s.nodes[len(s.nodes)-1].fd, s.leaf.name, &entry, noFollowStat) != nil || !sameControlStat(entry, s.leaf.stat) {
		return false
	}
	for i := len(s.nodes) - 1; i >= 0; i-- {
		before := s.nodes[i]
		after = opened{fd: before.fd}
		if !h.inspectControl(s, &after, false, i == len(s.nodes)-1) || !sameControlStat(before.stat, after.stat) || !sameFS(before.fs, after.fs) || !sameACL(before.acl, after.acl) {
			return false
		}
		if i > 0 && (syscall.Fstatat(s.nodes[i-1].fd, before.name, &entry, noFollowStat) != nil || !sameControlStat(entry, before.stat)) {
			return false
		}
	}
	return !h.terminal.Load()
}

// ReadAt uses the original held descriptor and does not depend on its cursor.
// The extra byte proves EOF within the admitted cap; guards also require the
// original exact size, metadata, filesystem, ACL and every no-follow edge.
func (h *nativeHeldControlSources) controlBytes(s *heldControlFile) ([]byte, bool) {
	if !h.controlGuard(s) {
		return nil, false
	}
	b := make([]byte, s.limit+1)
	n, err := s.file.ReadAt(b, 0)
	if err != io.EOF || n < 1 || n > s.limit || int64(n) != s.leaf.stat.Size || !h.controlGuard(s) {
		return nil, false
	}
	return b[:n], true
}

func (h *nativeHeldControlSources) controlContents(s *heldControlFile) bool {
	if s == nil || !s.ready {
		return false
	}
	b, ok := h.controlBytes(s)
	return ok && sha256.Sum256(b) == s.digest
}

func (h *nativeHeldControlSources) revalidateLocked() bool {
	if h.terminal.Load() || !h.controlContents(h.config) {
		return false
	}
	if h.key != nil && (h.ring == nil || !h.controlContents(h.key)) {
		return false
	}
	// Recheck both chains after all reads, including the first chain while the
	// second was read. No key is required during initial identity admission.
	return h.controlGuard(h.config) && (h.key == nil || h.controlGuard(h.key))
}

func (h *nativeHeldControlSources) revalidate() error {
	h.operation.Lock()
	defer h.operation.Unlock()
	if !h.revalidateLocked() {
		return ErrConfigAdmission
	}
	return nil
}

func (h *nativeHeldControlSources) close() error {
	h.closeOnce.Do(func() {
		// Invalidate first; original operations and close calls are then joined.
		h.terminal.Store(true)
		h.operation.Lock()
		defer h.operation.Unlock()
		for _, s := range []*heldControlFile{h.key, h.config} {
			if s == nil {
				continue
			}
			if s.hasLeaf {
				var err error
				if s.file != nil {
					err = s.file.Close()
				} else {
					err = syscall.Close(s.leaf.fd)
				}
				if err != nil {
					h.closeErr = errIdentityLifetimeShutdown
				}
			}
			for i := len(s.nodes) - 1; i >= 0; i-- {
				if syscall.Close(s.nodes[i].fd) != nil {
					h.closeErr = errIdentityLifetimeShutdown
				}
			}
		}
		if h.closeErr != nil {
			// No retry: the original close may already have released its FD.
			retainIdentityShutdown(h)
			return
		}
		h.ring = nil
		h.values = durableconfig.Values{}
		h.key, h.config = nil, nil
	})
	return h.closeErr
}
