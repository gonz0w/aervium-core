// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
)

// executableDigest checks operator-supplied binaries without executing a PATH
// lookup or retaining their paths in evidence. Identical binary copies reject.
func executableDigest(path string) ([32]byte, bool) {
	var empty [32]byte
	info, err := os.Lstat(path)
	if !filepath.IsAbs(path) || err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return empty, false
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return empty, false
	}
	defer root.Close()
	file, err := root.Open(filepath.Base(path))
	if err != nil {
		return empty, false
	}
	defer file.Close()
	actual, err := file.Stat()
	if err != nil || !os.SameFile(info, actual) {
		return empty, false
	}
	hash := sha256.New()
	size, err := io.Copy(hash, io.LimitReader(file, 128<<20+1))
	if err != nil || size > 128<<20 {
		return empty, false
	}
	return [32]byte(hash.Sum(nil)), true
}

// RunUpgrade proves both directions across two reviewed, distinct product
// executables through public SDK/process controls. Exact source revision/build
// provenance belongs to the operator/native runner, not a fabricated API field.
func RunUpgrade(ctx context.Context, previous, current string) (report Report) {
	report = Report{SDK: "root v1.47.1 / IAM v1.64.1 / STS v1.51.1", Passed: true}
	add := func(name string, ok bool) {
		report.Cases = append(report.Cases, Case{"M1-RESET-001", name, ok})
		report.Passed = report.Passed && ok
	}
	older, oldOK := executableDigest(previous)
	newer, newOK := executableDigest(current)
	add("distinct-reviewed-binaries", oldOK && newOK && older != newer)
	if !report.Passed {
		return
	}
	root, err := os.MkdirTemp("", "aervium-upgrade-")
	if err != nil {
		add("protected-operator-root", false)
		return
	}
	defer func() { add("operator-root-cleanup", os.RemoveAll(root) == nil) }()
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		add("protected-operator-root", false)
		return
	}
	root = resolved
	for _, direction := range []struct{ name, from, to string }{{"upgrade", previous, current}, {"rollback", current, previous}} {
		for _, mode := range []struct {
			name string
			kill bool
		}{{"graceful", false}, {"killed", true}} {
			runResetCycle(ctx, direction.from, direction.to, root, direction.name+"-"+mode.name, mode.kill, add)
		}
	}
	return
}
