// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"errors"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type PerformanceEnvironment struct {
	OS                 string `json:"os"`
	Architecture       string `json:"architecture"`
	Go                 string `json:"go"`
	GoMaxProcs         int    `json:"gomaxprocs"`
	CPUs               int    `json:"cpus"`
	MemoryBytes        uint64 `json:"memory_bytes"`
	KernelRelease      string `json:"kernel_release"`
	UserlandRelease    string `json:"userland_release"`
	ControlledDeclared bool   `json:"controlled_load_declared"`
}

func performanceEnvironment(ctx context.Context, controlled bool) PerformanceEnvironment {
	e := PerformanceEnvironment{OS: runtime.GOOS, Architecture: runtime.GOARCH, Go: runtime.Version(), GoMaxProcs: runtime.GOMAXPROCS(0), CPUs: runtime.NumCPU(), ControlledDeclared: controlled}
	sysctl := "/sbin/sysctl"
	key := "hw.physmem"
	if e.OS == "darwin" {
		sysctl, key = "/usr/sbin/sysctl", "hw.memsize"
	} else if e.OS == "openbsd" {
		key = "hw.physmem64"
	}
	if e.OS == "freebsd" || e.OS == "darwin" || e.OS == "openbsd" {
		e.MemoryBytes, _ = strconv.ParseUint(performanceSystemValue(ctx, sysctl, "-n", key), 10, 64)
	}
	if e.OS == "freebsd" {
		e.CPUs, _ = strconv.Atoi(performanceSystemValue(ctx, sysctl, "-n", "hw.ncpu"))
		e.KernelRelease = performanceSystemValue(ctx, "/bin/freebsd-version", "-r")
		e.UserlandRelease = performanceSystemValue(ctx, "/bin/freebsd-version", "-u")
	}
	return e
}

func performanceSystemValue(ctx context.Context, executable string, args ...string) string {
	bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	// Only fixed BSD base-tool paths/keys are used; no PATH lookup or shell.
	cmd := exec.CommandContext(bounded, executable, args...) // #nosec G204 -- fixed internal BSD base tools
	cmd.Env = []string{"LC_ALL=C"}
	data, err := cmd.Output()
	if err != nil || len(data) > 1024 {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func (e PerformanceEnvironment) eligible() bool {
	// hw.physmem can exclude reserved pages: require the recorded 2-GiB VM
	// plus a narrow observed-memory window, never accept the 4-GiB CI guest.
	const gib = uint64(1 << 30)
	return e.OS == "freebsd" && e.Architecture == "amd64" && e.Go == "go1.27.1" && e.GoMaxProcs == 2 && e.CPUs == 2 &&
		e.MemoryBytes >= 19*gib/10 && e.MemoryBytes <= 21*gib/10 && e.ControlledDeclared &&
		validPerformanceRelease(e.KernelRelease) && validPerformanceRelease(e.UserlandRelease)
}

func validPerformanceRelease(s string) bool {
	patch, ok := strings.CutPrefix(s, "15.1-RELEASE-p")
	if !ok || patch == "" {
		return false
	}
	for _, c := range patch {
		if c < '0' || c > '9' {
			return false
		}
	}
	number, err := strconv.Atoi(patch)
	return err == nil && number >= 4
}

func performanceRSS(ctx context.Context, pid int) (uint64, error) {
	value := performanceSystemValue(ctx, "/bin/ps", "-o", "rss=", "-p", strconv.Itoa(pid))
	return parsePerformanceRSS(value)
}

func parsePerformanceRSS(value string) (uint64, error) {
	value = strings.TrimSpace(value)
	for _, c := range value {
		if c < '0' || c > '9' {
			return 0, errors.New("invalid RSS observation")
		}
	}
	n, err := strconv.ParseUint(value, 10, 64)
	if err != nil || n == 0 || n > 1<<40 {
		return 0, errors.New("invalid RSS observation")
	}
	return n, nil
}
