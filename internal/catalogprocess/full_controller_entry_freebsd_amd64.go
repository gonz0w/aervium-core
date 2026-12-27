// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package catalogprocess

import (
	"context"
	"os"
	"slices"
	"syscall"
	"time"

	"github.com/gonz0w/aervium-core/internal/localidentity"
)

func fullControllerRoot(ctx context.Context) error {
	if !liveContext(ctx) {
		return errInstalled
	}
	jailed, e := syscall.SysctlUint32("security.jail.jailed")
	if e != nil || jailed != 0 {
		return errInstalled
	}
	c, e := localidentity.CaptureCredentials()
	if e != nil || !installedRootProfile(c) {
		return errInstalled
	}
	cwd, e := os.Getwd()
	if e != nil {
		return errInstalled
	}
	self, e := childKernelPath(int64(os.Getpid()))
	if e != nil || !fullControllerMetadata(os.Args, os.Environ(), cwd, self) || !liveContext(ctx) {
		return errInstalled
	}
	return nil
}
func fullControllerMainNative() int {
	// Starts once BEFORE reading/holding any native source; no renewed wall.
	if !fullControllerMetadata(os.Args, os.Environ(), "/", fullInstalledToolPaths[0]) {
		return 1
	}
	started := time.Now()
	ctx, cancel := context.WithDeadline(context.Background(), started.Add(30*time.Second))
	defer cancel()
	if fullControllerRoot(ctx) != nil {
		return 1
	}
	for _, fd := range []int{0, 1, 2} {
		var st syscall.Stat_t
		if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFIFO || syscall.SetNonblock(fd, true) != nil || packetMarkFD(fd) != nil {
			return 1
		}
	}
	input, output := os.NewFile(0, "full-controller-stdin"), os.NewFile(1, "full-controller-stdout")
	if input == nil || output == nil {
		return 1
	}
	first := started.Add(time.Second)
	if input.SetReadDeadline(first) != nil || output.SetWriteDeadline(started.Add(30*time.Second)) != nil {
		return 1
	}
	initial, initialCancel := context.WithDeadline(ctx, first)
	table, e := captureNativeFDTable(initial)
	initialCancel()
	if e != nil {
		_ = input.Close()
		_ = output.Close()
		return 1
	}
	admission, e := readFullHostAdmission(ctx, input, first)
	closeErr := input.Close()
	if e != nil || closeErr != nil {
		return 1
	}
	original, _ := ctx.Deadline()
	tight := original.Add(time.Duration(admission.deadline - original.UnixNano()))
	if original.Before(tight) {
		tight = original
	}
	work, stop := context.WithDeadline(ctx, tight)
	defer stop()
	if !liveContext(work) || output.SetWriteDeadline(tight) != nil {
		return 1
	}
	var pg *nativeFullPG
	ops := controllerOps{
		sources: func(work context.Context) (*installedSources, error) {
			s, e := newNativeFullInstalledSources(work, admission.bundle, admission.seed)
			if e != nil {
				return s, e
			}
			if !compiledFullEntryPrimitive().matches(s.state.seed.profile, table) {
				_ = s.close()
				return nil, errInstalled
			}
			return s, nil
		},
		server: func(work context.Context, s *installedSources) (*rootProcess, error) {
			var e error
			pg, e = newNativeFullPG(work, s)
			if e != nil {
				return nil, e
			}
			return pg.launch()
		},
		target: func(work context.Context, s *installedSources, server *rootProcess, fixture string) ([]byte, installedTarget, error) {
			if pg == nil || pg.sources != s || pg.server != server || !liveContext(work) {
				return nil, installedTarget{}, errInstalled
			}
			return pg.targetBytes(fixture)
		},
		targetGuard: func(work context.Context, _ string) error {
			if fullControllerRoot(work) != nil {
				return errInstalled
			}
			if pg == nil {
				return nil
			}
			return pg.guard(pg.server != nil)
		},
		targetClose: func() error {
			if pg == nil {
				return nil
			}
			return pg.close()
		},
		helper: func(work context.Context, s *installedSources, kind, peer string) (*rootProcess, error) {
			return newNativeFullRootHelper(work, s, kind, peer)
		},
		root: func() bridgeIdentity {
			c, e := localidentity.CaptureCredentials()
			if e != nil || !installedRootProfile(c) {
				return bridgeIdentity{}
			}
			pid := os.Getpid()
			if pid < 1 || pid > 2147483647 {
				return bridgeIdentity{}
			}
			return bridgeIdentity{pid: uint32(pid), groups: slices.Clone(c.Groups)}
		},
		absence: func(pid int64) syscall.Errno {
			if pid < 1 || pid > 2147483647 {
				return syscall.EINVAL
			}
			if e := syscall.Kill(int(pid), 0); e != nil {
				if value, ok := e.(syscall.Errno); ok {
					return value
				}
				return syscall.EIO
			}
			return 0
		},
	}
	controller, e := newControllerProfile(work, ops, true)
	if e != nil {
		_ = output.Close()
		return 1
	}
	controller.state.admissionFixture = admission.fixture
	results, e := controller.run()
	if pg != nil && pg.close() != nil {
		e = errCleanup
	}
	if e != nil || !liveContext(work) {
		_ = output.Close()
		return 1
	}
	if writeFullController(work, output, results) != nil {
		_ = output.Close()
		return 1
	}
	if output.Close() != nil || !liveContext(work) {
		return 1
	}
	return 0
}
