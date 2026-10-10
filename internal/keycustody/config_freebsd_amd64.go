// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"os"
	"strings"
	"syscall"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
)

type configObject uint8

const (
	configAncestor configObject = iota
	configDirectory
	configFile
)

// ReadConfig reads a root-controlled config on an inspected descriptor, binds
// its location/GID and revalidates every edge. This isolated component does not
// admit caller identity/group membership, target separation, locks or startup.
// No pathname fallback exists outside the qualified FreeBSD/amd64 profile.
func ReadConfig(path string) (*durableconfig.Config, error) {
	return readConfig(path, nil)
}

// The unexported hook is a deterministic native substitution-test seam.
func readConfig(path string, hook func(string)) (config *durableconfig.Config, err error) {
	parts, ok := components(path)
	if !ok || len(parts) < 2 || parts[len(parts)-1] != "config-v1.json" {
		return nil, ErrConfigAdmission
	}
	release, e := syscall.Sysctl("kern.osrelease")
	if e != nil || !(release == "15.1-RELEASE" || strings.HasPrefix(release, "15.1-RELEASE-p")) {
		return nil, ErrConfigUnsupported
	}
	var nodes []opened
	var file *os.File
	defer func() {
		if file != nil && file.Close() != nil {
			config, err = nil, ErrConfigAdmission
		}
		for i := len(nodes) - 1; i >= 0; i-- {
			if syscall.Close(nodes[i].fd) != nil {
				config, err = nil, ErrConfigAdmission
			}
		}
	}()
	fd, e := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, ErrConfigAdmission
	}
	nodes = append(nodes, opened{fd: fd})
	if !inspectConfig(&nodes[0], configAncestor) {
		return nil, ErrConfigAdmission
	}
	for i, name := range parts[:len(parts)-1] {
		fd, e = openAt(nodes[len(nodes)-1].fd, name, true)
		if e != nil {
			return nil, ErrConfigAdmission
		}
		nodes = append(nodes, opened{fd: fd, name: name})
		kind := configAncestor
		if i == len(parts)-2 {
			kind = configDirectory
		}
		if !inspectConfig(&nodes[len(nodes)-1], kind) {
			return nil, ErrConfigAdmission
		}
	}
	parent := &nodes[len(nodes)-1]
	name := parts[len(parts)-1]
	var entry syscall.Stat_t
	if syscall.Fstatat(parent.fd, name, &entry, noFollowStat) != nil {
		return nil, ErrConfigAdmission
	}
	if hook != nil {
		hook("before-open")
	}
	fd, e = openAt(parent.fd, name, false)
	if e != nil {
		return nil, ErrConfigAdmission
	}
	file = os.NewFile(uintptr(fd), "durable-config")
	if file == nil {
		_ = syscall.Close(fd)
		return nil, ErrConfigAdmission
	}
	leaf := opened{fd: fd}
	if !inspectConfig(&leaf, configFile) || !sameStat(entry, leaf.stat) || leaf.stat.Gid != parent.stat.Gid {
		return nil, ErrConfigAdmission
	}
	if hook != nil {
		hook("before-read")
	}
	config, e = durableconfig.Read(file)
	if e != nil {
		return nil, ErrConfigAdmission
	}
	values, e := config.Values()
	if e != nil || values.Owners.OperatorGID != leaf.stat.Gid {
		return nil, ErrConfigAdmission
	}
	expected, _, e := config.ControlFiles()
	if e != nil || expected != path {
		return nil, ErrConfigAdmission
	}
	if hook != nil {
		hook("after-read")
	}
	if !unchangedConfig(leaf, configFile) {
		return nil, ErrConfigAdmission
	}
	if syscall.Fstatat(parent.fd, name, &entry, noFollowStat) != nil || !sameStat(entry, leaf.stat) {
		return nil, ErrConfigAdmission
	}
	for i := len(nodes) - 1; i >= 0; i-- {
		kind := configAncestor
		if i == len(nodes)-1 {
			kind = configDirectory
		}
		if !unchangedConfig(nodes[i], kind) {
			return nil, ErrConfigAdmission
		}
		if i > 0 && (syscall.Fstatat(nodes[i-1].fd, nodes[i].name, &entry, noFollowStat) != nil || !sameStat(entry, nodes[i].stat)) {
			return nil, ErrConfigAdmission
		}
	}
	return config, nil
}

func inspectConfig(o *opened, kind configObject) bool {
	if syscall.Fstat(o.fd, &o.stat) != nil || o.stat.Uid != 0 {
		return false
	}
	s := o.stat
	switch kind {
	case configAncestor:
		if s.Mode&syscall.S_IFMT != syscall.S_IFDIR || s.Mode&07022 != 0 {
			return false
		}
	case configDirectory:
		if s.Mode&syscall.S_IFMT != syscall.S_IFDIR || s.Mode&07777 != 0750 {
			return false
		}
	case configFile:
		if s.Mode&syscall.S_IFMT != syscall.S_IFREG || s.Mode&07777 != 0640 || s.Nlink != 1 || s.Size < 1 || s.Size > durableconfig.MaxBytes {
			return false
		}
	default:
		return false
	}
	return inspectFS(o, func(a nativeACL) bool { return configACLSafe(a, kind) })
}

func unchangedConfig(before opened, kind configObject) bool {
	after := opened{fd: before.fd}
	return inspectConfig(&after, kind) && sameStat(before.stat, after.stat) && sameFS(before.fs, after.fs) && sameACL(before.acl, after.acl)
}

// Retain the same three-role ALLOW-only encoding. Control group gets data read
// and directory search; everyone gets metadata only. No mutation is delegated.
func configACLSafe(a nativeACL, kind configObject) bool {
	if kind == configAncestor {
		return aclSafe(a, false)
	}
	if kind != configDirectory && kind != configFile {
		return false
	}
	if a.MaxCount != 254 || a.Count != 3 || a.Spare != ([4]int32{}) {
		return false
	}
	const all = uint32(0xffff &^ 0x6)
	const metadata = uint32(0x40 | 0x200 | 0x1000 | 0x8000)
	required := uint32(0x8) // ACL_READ_DATA / ACL_LIST_DIRECTORY
	if kind == configDirectory {
		required |= 0x1
	} // ACL_EXECUTE
	for i, tag := range [3]uint32{1, 4, 0x40} {
		e := a.Entries[i]
		if e.Tag != tag || e.ID != aclUndefinedID || e.Type != 0x100 || e.Flags != 0 || e.Perm & ^all != 0 {
			return false
		}
		if i == 1 && (e.Perm & ^(metadata|required) != 0 || e.Perm&required != required) {
			return false
		}
		if i == 2 && e.Perm & ^metadata != 0 {
			return false
		}
	}
	return true
}
