// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPerformanceWorkloadAllClientsBothActionsAndExactCount(t *testing.T) {
	var mu sync.Mutex
	seen := map[int]bool{}
	counts := [performanceClients][2]int{}
	samples := runPerformanceWorkload(context.Background(), performanceRequests, func(worker, index int) PerformanceSample {
		mu.Lock()
		defer mu.Unlock()
		if worker < 0 || worker >= performanceClients || index < 0 || index >= performanceRequests || seen[index] {
			t.Error("duplicate or out-of-range request")
		}
		seen[index] = true
		action := (index/performanceClients + worker) % 2
		counts[worker][action]++
		name := "GetCallerIdentity"
		if action == 1 {
			name = "GetUser"
		}
		return PerformanceSample{name, 1, true}
	})
	if len(samples) != 10000 || len(seen) != 10000 {
		t.Fatal("not exactly 10,000 distinct requests")
	}
	totals := [2]int{}
	for _, count := range counts {
		if count[0] < 156 || count[1] < 156 {
			t.Fatal("a client did not perform both operations")
		}
		totals[0] += count[0]
		totals[1] += count[1]
	}
	if totals != [2]int{5000, 5000} {
		t.Fatal("workload mix changed")
	}
}

func TestPerformanceCanceledRequestsCannotPass(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	samples := runPerformanceWorkload(ctx, 10000, func(int, int) PerformanceSample {
		t.Error("canceled request started")
		return PerformanceSample{"GetUser", 1, true}
	})
	_, _, _, errors := summarizePerformance(samples)
	if errors != 10000 {
		t.Fatal("unexecuted requests hidden")
	}
}

func TestPerformancePercentilesIncludeErrorsAndStrictBudgets(t *testing.T) {
	samples := make([]PerformanceSample, 10000)
	for i := range samples {
		samples[i] = PerformanceSample{"GetUser", int64(i+1) * 1000, i != 9999}
	}
	p50, p95, p99, errors := summarizePerformance(samples)
	if p50 != 5000000 || p95 != 9500000 || p99 != 9900000 || errors != 1 {
		t.Fatal("nearest-rank percentiles or failures incorrect")
	}
	r := PerformanceReport{Samples: samples, P95NS: int64(49 * time.Millisecond), RSSPeakKiB: 128*1024 - 1}
	if !performanceBudgets(r) {
		t.Fatal("valid strict budgets rejected")
	}
	r.P95NS = int64(50 * time.Millisecond)
	if performanceBudgets(r) {
		t.Fatal("latency boundary accepted")
	}
	r.P95NS = 1
	r.RSSPeakKiB = 128 * 1024
	if performanceBudgets(r) {
		t.Fatal("memory boundary accepted")
	}
	r.RSSPeakKiB = 1
	r.Errors = 1
	if performanceBudgets(r) {
		t.Fatal("failed request hidden by fast percentiles")
	}
}

func TestPerformanceRejectsUnqualifiedReleaseEnvironment(t *testing.T) {
	valid := PerformanceEnvironment{OS: "freebsd", Architecture: "amd64", Go: "go1.27.1", GoMaxProcs: 2, CPUs: 2, MemoryBytes: 2 << 30, KernelRelease: "15.1-RELEASE-p4", UserlandRelease: "15.1-RELEASE-p4", ControlledDeclared: true}
	if !valid.eligible() {
		t.Fatal("recorded environment rejected")
	}
	for _, change := range []func(*PerformanceEnvironment){
		func(e *PerformanceEnvironment) { e.OS = "darwin" },
		func(e *PerformanceEnvironment) { e.Architecture = "arm64" },
		func(e *PerformanceEnvironment) { e.Go = "go1.27.2" },
		func(e *PerformanceEnvironment) { e.GoMaxProcs = 4 },
		func(e *PerformanceEnvironment) { e.CPUs = 4 },
		func(e *PerformanceEnvironment) { e.MemoryBytes = 4 << 30 },
		func(e *PerformanceEnvironment) { e.MemoryBytes = 1 << 30 },
		func(e *PerformanceEnvironment) { e.ControlledDeclared = false },
		func(e *PerformanceEnvironment) { e.KernelRelease = "15.1-RELEASE-p4-private" },
		func(e *PerformanceEnvironment) { e.UserlandRelease = "15.0-RELEASE" },
		func(e *PerformanceEnvironment) { e.KernelRelease = "15.1-RELEASE-p3" },
		func(e *PerformanceEnvironment) { e.UserlandRelease = "15.1-RELEASE" },
	} {
		e := valid
		change(&e)
		if e.eligible() {
			t.Fatal("unqualified environment accepted")
		}
	}
}

func TestPerformanceRSSRejectsAmbiguousAndInvalidReadings(t *testing.T) {
	for _, value := range []string{"", "0", "-1", "12\n34", "12 KiB", "18446744073709551616"} {
		if _, err := parsePerformanceRSS(value); err == nil {
			t.Fatal("invalid observation accepted")
		}
	}
	if n, err := parsePerformanceRSS("  12345\n"); err != nil || n != 12345 {
		t.Fatal("BSD RSS reading rejected")
	}
}

func TestPerformanceAuditRequiresMutationPairReadResultsAndRedaction(t *testing.T) {
	b := Bundle{Account: "000000000001", UserID: "AIDAABCDEFGHIJKLMNOPQ", AccessKeyID: "synthetic-key", SecretAccessKey: "synthetic-secret"}
	warning := "Developer probe only: identity state resets on restart; all 23 scoped IAM/STS operations are implemented; users, roles, keys and sessions are ephemeral.\n"
	event := func(id, action, phase, result string) string {
		service := "iam"
		if action == "GetCallerIdentity" {
			service = "sts"
		}
		resource := "AIDAABCDEFGHIJKLMNOPQ"
		return fmt.Sprintf("{\"time\":\"2026-10-03T00:00:00Z\",\"request_id\":\"%s\",\"service\":\"%s\",\"action\":\"%s\",\"account\":\"000000000001\",\"principal_id\":\"%s\",\"resource_id\":\"%s\",\"result\":\"%s\",\"phase\":\"%s\",\"latency_us\":1}\n", id, service, action, b.UserID, resource, result, phase)
	}
	one, two, three := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)
	mutate := event(one, "CreateUser", "attempt", "attempt") + event(one, "CreateUser", "result", "success")
	read := event(two, "GetUser", "result", "success")
	identity := event(three, "GetCallerIdentity", "result", "success")
	valid := warning + mutate + read + identity
	if count, ok := validatePerformanceAudit(strings.NewReader(valid), b); !ok || count != 3 {
		t.Fatal("complete audited workload rejected")
	}
	for _, invalid := range []string{
		mutate + read,
		warning + valid,
		warning + event(one, "CreateUser", "result", "success"),
		warning + event(one, "CreateUser", "attempt", "attempt"),
		valid + read,
		warning + event(two, "GetUser", "attempt", "attempt") + read,
		strings.Replace(valid, b.UserID, "synthetic-secret", 1),
		strings.Replace(valid, "\"latency_us\":1", "\"latency_us\":-1", 1),
		strings.Replace(valid, "\"service\":\"sts\"", "\"service\":\"iam\"", 1),
		strings.Replace(valid, "\"result\":\"success\"", "\"result\":\"error\"", 1),
		strings.Replace(valid, "AIDAABCDEFGHIJKLMNOPQ", "private-resource-name", 1),
		strings.Replace(valid, "\"action\":\"GetUser\"", "\"action\":\"GetUser\",\"action\":\"GetUser\"", 1),
	} {
		if _, ok := validatePerformanceAudit(strings.NewReader(invalid), b); ok {
			t.Fatal("incomplete, ambiguous or sensitive audit accepted")
		}
	}
}

func TestPerformanceUnsafeExecutableInputIsRedacted(t *testing.T) {
	for _, path := range []string{"private-input", "/does-not-exist/private-input", t.TempDir()} {
		report := RunPerformance(context.Background(), path, true, false)
		data, err := json.Marshal(report)
		if report.Passed || report.ReleaseAccepted || err != nil || bytes.Contains(data, []byte(path)) {
			t.Fatal("unsafe input accepted or disclosed")
		}
	}
}

func TestPerformancePublicIntegration(t *testing.T) {
	server := os.Getenv("AERVIUM_PERFORMANCE_SERVER")
	if server == "" {
		t.Skip("explicit Core executable required for performance workload smoke")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	report := RunPerformance(ctx, server, true, false)
	if !report.Passed || report.ReleaseAccepted || report.Identities != 100 || len(report.Samples) != 10000 || report.Errors != 0 || report.AuditRequests != 11123 || report.RUsagePeakKiB == 0 {
		for _, c := range report.Cases {
			if !c.Passed {
				t.Log(c.Name)
			}
		}
		t.Fatal("full public performance workload smoke failed")
	}
}
