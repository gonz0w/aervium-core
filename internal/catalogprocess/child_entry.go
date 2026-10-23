// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"context"
	"slices"
	"strconv"
	"time"

	"github.com/gonz0w/aervium-core/internal/localidentity"
)

// Detached observations are comparisons only. Native construction captures
// actual self/getppid/path/credential observations; host tests substitute them.
// No parsed PID becomes a process handle, signal target or server authority.
type childEntryObservation struct {
	pid, parent          int64
	credentials          localidentity.Credentials
	argv, env            [3]string
	cwd, self, parentExe string
}

func (childEntryObservation) String() string     { return "[child entry observation redacted]" }
func (v childEntryObservation) GoString() string { return v.String() }
func childToolIndex(kind string) int {
	if kind == "owner" {
		return 1
	}
	if kind == "observer" {
		return 2
	}
	return -1
}
func (v childEntryObservation) entry(ctx context.Context, kind, peer string) (time.Time, bool) {
	return v.entryProfile(ctx, kind, peer, false)
}
func (v childEntryObservation) entryProfile(ctx context.Context, kind, peer string, full bool) (time.Time, bool) {
	paths := installedToolPaths
	if full {
		paths = fullInstalledToolPaths
	}
	i := childToolIndex(kind)
	if i < 0 || !inheritedPacketContext(ctx) || (peer != "runtime" && peer != "migrator") || v.pid < 1 || v.pid > 2147483647 || v.parent <= 1 || v.parent > 2147483647 || v.parent == v.pid || v.argv[0] != paths[i] || v.argv[1] != peer || v.self != paths[i] || v.parentExe != paths[0] || v.cwd != "/" {
		return time.Time{}, false
	}
	// Environment order has no authority, but duplicates/extra entries do.
	env := v.env
	slices.Sort(env[:])
	want := [3]string{"LANG=C", "LC_ALL=C", "PATH=/usr/bin:/bin"}
	if env != want {
		return time.Time{}, false
	}
	ns, e := strconv.ParseInt(v.argv[2], 10, 64)
	if e != nil || ns <= 0 || strconv.FormatInt(ns, 10) != v.argv[2] {
		return time.Time{}, false
	}
	d, _ := ctx.Deadline()
	if ns > d.UnixNano() {
		return time.Time{}, false
	}
	tight := d.Add(time.Duration(ns - d.UnixNano()))
	c := v.credentials
	if !time.Now().Before(tight) || c.Tainted || c.RealUID == 0 || c.RealUID > 2147483647 || c.EffectiveUID != c.RealUID || c.SavedUID != c.RealUID || c.RealGID == 0 || c.RealGID > 2147483647 || c.EffectiveGID != c.RealGID || c.SavedGID != c.RealGID || len(c.Groups) < 1 || len(c.Groups) > 3 {
		return time.Time{}, false
	}
	for i, g := range c.Groups {
		if g == 0 || g > 2147483647 || i > 0 && g <= c.Groups[i-1] {
			return time.Time{}, false
		}
	}
	return tight, true
}
func (v childEntryObservation) same(w childEntryObservation) bool {
	c, d := v.credentials, w.credentials
	return v.pid == w.pid && v.parent == w.parent && v.argv == w.argv && v.env == w.env && v.cwd == w.cwd && v.self == w.self && v.parentExe == w.parentExe && c.RealUID == d.RealUID && c.EffectiveUID == d.EffectiveUID && c.SavedUID == d.SavedUID && c.RealGID == d.RealGID && c.EffectiveGID == d.EffectiveGID && c.SavedGID == d.SavedGID && c.Tainted == d.Tainted && slices.Equal(c.Groups, d.Groups)
}
func (v childEntryObservation) peer(seed installedSeed, kind, peer string) bool {
	index := 1
	if peer == "migrator" {
		index = 2
	}
	if kind == "observer" {
		index = 3
	}
	a := seed.identities[index]
	c := v.credentials
	if a.count < 1 || a.count > 3 || int64(c.RealUID) != a.uid || int64(c.RealGID) != a.gid || len(c.Groups) != a.count {
		return false
	}
	for i, g := range c.Groups {
		if int64(g) != a.groups[i] {
			return false
		}
	}
	return true
}
func (v childEntryObservation) identities() ([2]bridgeIdentity, error) {
	parent, ok := installedPositiveID(v.parent)
	pid, valid := installedPositiveID(v.pid)
	if !ok || !valid {
		return [2]bridgeIdentity{}, errInstalled
	}
	c := v.credentials
	return [2]bridgeIdentity{{pid: parent, groups: []uint32{0}}, {pid: pid, uid: c.RealUID, euid: c.EffectiveUID, gid: c.RealGID, egid: c.EffectiveGID, groups: slices.Clone(c.Groups)}}, nil
}

// Exactly two bounded observations, no retry or cached parent lookup. Own each
// group slice so provider buffer reuse cannot rewrite the initial comparison.
func captureChildStable(ctx context.Context, observe func(context.Context) (childEntryObservation, error)) (childEntryObservation, error) {
	if !inheritedPacketContext(ctx) || observe == nil {
		return childEntryObservation{}, errInstalled
	}
	a, e := observe(ctx)
	if e != nil || !liveContext(ctx) {
		return childEntryObservation{}, errInstalled
	}
	a.credentials.Groups = slices.Clone(a.credentials.Groups)
	b, e := observe(ctx)
	if e != nil || !liveContext(ctx) || !a.same(b) {
		return childEntryObservation{}, errInstalled
	}
	b.credentials.Groups = slices.Clone(b.credentials.Groups)
	return b, nil
}
