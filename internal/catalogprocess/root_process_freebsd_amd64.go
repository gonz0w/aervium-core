// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package catalogprocess

import (
	"context"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strconv"
	"syscall"
	"time"

	"github.com/gonz0w/aervium-core/internal/localidentity"
)

type nativeRootRoute struct {
	pair     *nativePacketPair
	identity bridgeIdentity
}

func (r *nativeRootRoute) childFile() *os.File {
	r.pair.mu.Lock()
	defer r.pair.mu.Unlock()
	return r.pair.original[1]
}
func (r *nativeRootRoute) handed() error { return r.pair.closeOriginal(1) }
func (r *nativeRootRoute) bind(ctx context.Context, p *os.Process) (*packetEndpoint, error) {
	if !liveContext(ctx) || p == nil || p.Pid < 1 || p.Pid > 2147483647 {
		return nil, errClient
	}
	v := r.identity
	v.pid = uint32(p.Pid)
	endpoint, e := r.pair.wrap(0, v)
	if e != nil {
		return endpoint, e
	}
	if e = r.pair.closeOriginal(0); e != nil {
		return endpoint, e
	}
	return endpoint, nil
}
func (r *nativeRootRoute) close() error { return r.pair.close() }

// Low-level fixed helper construction, NOT native/profile/fixture admission.
// No installed command calls it. Any new guest/harness execution still requires
// separately reviewed exact binaries, profiles and measurement scope. A sealed
// target/valid packet/child output alone supplies no server or parent authority.
// The PG server's independently held executable/library admission and native
// constructor are absent; this function deliberately handles only Go helpers.
func newNativeRootHelper(ctx context.Context, sources *installedSources, kind, peer string) (*rootProcess, error) {
	return newNativeRootHelperProfile(ctx, sources, kind, peer, false)
}
func newNativeFullRootHelper(ctx context.Context, sources *installedSources, kind, peer string) (*rootProcess, error) {
	return newNativeRootHelperProfile(ctx, sources, kind, peer, true)
}
func newNativeRootHelperProfile(ctx context.Context, sources *installedSources, kind, peer string, full bool) (*rootProcess, error) {
	if !liveContext(ctx) || sources == nil || sources.state == nil || (kind != "owner" && kind != "observer") || (peer != "runtime" && peer != "migrator") {
		return nil, errInstalled
	}
	d, _ := ctx.Deadline()
	if time.Until(d) > 5*time.Second || d.UnixNano() <= 0 {
		return nil, errInstalled
	}
	if sources.state.full != full || !sources.state.sealed || len(sources.state.records) != 17 {
		return nil, errInstalled
	}
	for _, r := range sources.state.records {
		if _, ok := r.held.(*nativeInstalledSource); !ok {
			return nil, errInstalled
		}
	}
	guard := func(work context.Context) error {
		if !liveContext(work) {
			return errInstalled
		}
		c, e := localidentity.CaptureCredentials()
		if e != nil || !installedRootProfile(c) || sources.guard() != nil || !liveContext(work) {
			return errInstalled
		}
		return nil
	}
	if guard(ctx) != nil {
		return nil, errInstalled
	}
	index := 1
	if peer == "migrator" {
		index = 2
	}
	if kind == "observer" {
		index = 3
	}
	a := sources.state.seed.identities[index]
	uid, ok := installedPositiveID(a.uid)
	gid, valid := installedPositiveID(a.gid)
	if !ok || !valid || a.count < 1 || a.count > 3 {
		return nil, errInstalled
	}
	groups := make([]uint32, a.count)
	for i, g := range a.groups[:a.count] {
		v, ok := installedPositiveID(g)
		if !ok {
			return nil, errInstalled
		}
		groups[i] = v
	}
	paths := installedToolPaths
	if full {
		paths = fullInstalledToolPaths
	}
	path := paths[1]
	if kind == "observer" {
		path = paths[2]
	}
	argv := []string{path, peer, strconv.FormatInt(d.UnixNano(), 10)}
	env := []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}
	credential := func() *syscall.SysProcAttr {
		return &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: slices.Clone(groups), NoSetGroups: false}}
	}
	var current rootLaunchRoute
	ops := rootProcessOps{guard: guard,
		route: func(work context.Context) (rootLaunchRoute, error) {
			p, e := acquireNativePacketPair(work)
			if p == nil {
				return nil, e
			}
			r := &nativeRootRoute{pair: p, identity: bridgeIdentity{uid: uid, euid: uid, gid: gid, egid: gid, groups: slices.Clone(groups)}}
			current = r
			return r, e
		},
		validate: func(c *exec.Cmd, r rootLaunchRoute) bool {
			return r != nil && r == current && c.Path == path && slices.Equal(c.Args, argv) && slices.Equal(c.Env, env) && c.Dir == "/" && reflect.DeepEqual(c.SysProcAttr, credential()) && len(c.ExtraFiles) == 1 && c.ExtraFiles[0] == r.childFile()
		},
	}
	ops.h = defaults(func() (*exec.Cmd, error) {
		if current == nil {
			return nil, errInstalled
		}
		var c *exec.Cmd
		if full && kind == "owner" {
			c = exec.Command("/usr/local/libexec/aervium-schema-full-owner-v1", peer, strconv.FormatInt(d.UnixNano(), 10)) // #nosec G204 -- fixed full profile path and enum/deadline only; exact revalidation before Start, no shell or supplied executable.
		} else if full {
			c = exec.Command("/usr/local/libexec/aervium-schema-full-observer-v1", peer, strconv.FormatInt(d.UnixNano(), 10)) // #nosec G204 -- fixed full profile path and enum/deadline only; exact revalidation before Start, no shell or supplied executable.
		} else if kind == "owner" {
			c = exec.Command("/usr/local/libexec/aervium-schema-role-owner-v1", peer, strconv.FormatInt(d.UnixNano(), 10)) // #nosec G204 -- fixed reviewed path, exact runtime/migrator enum and positive original <=5s deadline; no shell or caller path. Revalidated before Start; see M2-catalog-root-processes.md.
		} else {
			c = exec.Command("/usr/local/libexec/aervium-schema-role-observer-v1", peer, strconv.FormatInt(d.UnixNano(), 10)) // #nosec G204 -- fixed reviewed path, exact runtime/migrator enum and positive original <=5s deadline; no shell or caller path. Revalidated before Start; see M2-catalog-root-processes.md.
		}
		c.Env = slices.Clone(env)
		c.Dir = "/"
		c.SysProcAttr = credential()
		c.ExtraFiles = []*os.File{current.childFile()}
		return c, nil
	})
	return newRootProcessProfile(ctx, kind, peer, ops, full)
}
