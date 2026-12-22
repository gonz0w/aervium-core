// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

const performanceRequests = 10000
const performanceClients = 32
const performanceWarmupPerClient = 32
const performanceAuditLimit = 64 << 20

type PerformanceSample struct {
	Action    string `json:"action"`
	LatencyNS int64  `json:"latency_ns"`
	Passed    bool   `json:"passed"`
}
type PerformanceRSSSample struct {
	ElapsedUS int64  `json:"elapsed_us"`
	KiB       uint64 `json:"rss_kib"`
}
type PerformanceReport struct {
	SchemaVersion   int                    `json:"schema_version"`
	Requirement     string                 `json:"requirement"`
	Mode            string                 `json:"mode"`
	SDK             string                 `json:"sdk"`
	Environment     PerformanceEnvironment `json:"environment"`
	ServerSHA256    string                 `json:"server_sha256"`
	Identities      int                    `json:"identities"`
	Clients         int                    `json:"clients"`
	WarmupRequests  int                    `json:"warmup_requests"`
	Requests        int                    `json:"requests"`
	Errors          int                    `json:"errors"`
	P50NS           int64                  `json:"p50_ns"`
	P95NS           int64                  `json:"p95_ns"`
	P99NS           int64                  `json:"p99_ns"`
	WallNS          int64                  `json:"measured_wall_ns"`
	RSSPeakKiB      uint64                 `json:"rss_peak_kib"`
	RUsagePeakKiB   uint64                 `json:"rusage_peak_kib"`
	RSSIntervalMS   int                    `json:"rss_interval_ms"`
	AuditRequests   int                    `json:"audit_requests"`
	Samples         []PerformanceSample    `json:"samples"`
	RSSSamples      []PerformanceRSSSample `json:"rss_samples"`
	Cases           []Case                 `json:"cases"`
	BudgetsMet      bool                   `json:"budgets_met"`
	ReleaseAccepted bool                   `json:"release_accepted"`
	Passed          bool                   `json:"passed"`
}

// RunPerformance is a bounded lab/operator workload, not an AWS reference test.
// Smoke runs exercise the same workload but can never accept the release gate.
func RunPerformance(ctx context.Context, server string, smoke, controlled bool) (report PerformanceReport) {
	label, sdkOK := linkedSDK(true)
	report = PerformanceReport{SchemaVersion: 1, Requirement: "M1-PERF-001", Mode: "release", SDK: label, Clients: performanceClients, Requests: performanceRequests, WarmupRequests: performanceClients * performanceWarmupPerClient, RSSIntervalMS: 50, Passed: sdkOK}
	if smoke {
		report.Mode = "smoke"
	}
	if !report.Passed {
		report.Cases = []Case{}
		return
	}
	add := func(name string, ok bool) {
		report.Cases = append(report.Cases, Case{"M1-PERF-001", name, ok})
		report.Passed = report.Passed && ok
	}
	defer func() {
		report.BudgetsMet = performanceBudgets(report)
		report.ReleaseAccepted = !smoke && report.Environment.eligible() && report.Passed && report.BudgetsMet
		if !smoke {
			report.Passed = report.ReleaseAccepted
		}
	}()
	report.Environment = performanceEnvironment(ctx, controlled)
	add("recorded-environment", smoke || report.Environment.eligible())
	if !report.Passed {
		return
	}
	info, err := os.Lstat(server)
	build, buildErr := buildinfo.ReadFile(server)
	add("reviewed-executable-input", filepath.IsAbs(server) && err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 && buildErr == nil && build.GoVersion == "go1.27.1" && (build.Main.Path == "github.com/gonz0w/aervium-core" || build.Main.Path == "github.com/gonz0w/bsdcloud-core") && len(build.Deps) == 0)
	if !report.Passed {
		return
	}
	report.ServerSHA256, err = performanceFileHash(server)
	add("server-hash", err == nil)
	if !report.Passed {
		return
	}
	root, err := os.MkdirTemp("", "aervium-performance-")
	add("protected-operator-root", err == nil)
	if err != nil {
		return
	}
	temporaryRoot := root
	defer func() { add("operator-root-cleanup", os.RemoveAll(temporaryRoot) == nil) }()
	root, err = filepath.EvalSymlinks(root)
	add("resolved-operator-root", err == nil)
	if err != nil {
		return
	}
	auditPath := filepath.Join(root, "audit.private")
	audit, err := os.OpenFile(auditPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	add("private-file-audit-sink", err == nil)
	if err != nil {
		return
	}
	defer audit.Close()
	workCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	p, err := startOperatorProcessConfigured(workCtx, server, root, "000000000001", nil, audit, "2")
	add("process-start", err == nil)
	if err != nil {
		return
	}
	stopSampling := samplePerformanceRSS(workCtx, p.cmd.Process.Pid, audit, cancel)
	defer func() {
		var sampleOK bool
		report.RSSSamples, sampleOK = stopSampling()
		add("rss-observations", sampleOK && len(report.RSSSamples) > 0)
		for _, sample := range report.RSSSamples {
			if sample.KiB > report.RSSPeakKiB {
				report.RSSPeakKiB = sample.KiB
			}
		}
		add("process-stop", p.stop(false))
		if p.cmd.ProcessState != nil {
			if usage, ok := p.cmd.ProcessState.SysUsage().(*syscall.Rusage); ok && usage.Maxrss > 0 {
				report.RUsagePeakKiB = uint64(usage.Maxrss)
				if runtime.GOOS == "darwin" {
					report.RUsagePeakKiB = (report.RUsagePeakKiB + 1023) / 1024
				}
			}
		}
		add("child-peak-rss-observed", report.RUsagePeakKiB > 0)
		if report.RUsagePeakKiB > report.RSSPeakKiB {
			report.RSSPeakKiB = report.RUsagePeakKiB
		}
		_, fixtureErr := os.Lstat(filepath.Dir(p.path))
		add("fixture-removal", os.IsNotExist(fixtureErr))
		add("audit-file-sync", audit.Sync() == nil)
		add("audit-file-close", audit.Close() == nil)
		count, auditOK := reviewPerformanceAudit(auditPath, p.fixture.bundle)
		report.AuditRequests = count
		add("audit-redaction-and-exact-pairs", auditOK && count == 99+report.WarmupRequests+performanceRequests)
		after, hashErr := performanceFileHash(server)
		add("server-hash-unchanged", hashErr == nil && after == report.ServerSHA256)
	}()
	seed := clientsForOperator(p.fixture)
	defer seed.close()
	names, ids, arns := []string{"bootstrap"}, []string{p.fixture.bundle.UserID}, []string{p.fixture.bundle.ARN}
	for i := 1; i < 100; i++ {
		name := fmt.Sprintf("perf-user-%03d", i)
		user, createErr := seed.iam.CreateUser(workCtx, &iam.CreateUserInput{UserName: aws.String(name)})
		if createErr != nil || user == nil || user.User == nil || aws.ToString(user.User.UserName) != name || aws.ToString(user.User.UserId) == "" || aws.ToString(user.User.Arn) == "" {
			add("seed-99-users", false)
			return
		}
		names, ids, arns = append(names, name), append(ids, aws.ToString(user.User.UserId)), append(arns, aws.ToString(user.User.Arn))
	}
	report.Identities = len(names)
	add("seed-99-users", report.Identities == 100)
	diagnostic, _, closeDiagnostics := newHTTPClient(p.fixture, true)
	defer closeDiagnostics()
	checkHealth := func() (diagnosticHealth, diagnosticHealth, bool) {
		i, _, a := fetchDiagnostics(workCtx, diagnostic, p.fixture.bundle, "iam")
		s, _, b := fetchDiagnostics(workCtx, diagnostic, p.fixture.bundle, "sts")
		return i, s, a && b && i.Objects == (diagnosticObjects{Users: 100, Keys: 1}) && s.Objects == i.Objects
	}
	_, _, ready := checkHealth()
	add("public-100-user-audit-ready-control", ready)
	if !report.Passed {
		return
	}
	clients := make([]operatorClients, performanceClients)
	for i := range clients {
		clients[i] = clientsForOperator(p.fixture)
		defer clients[i].close()
	}
	request := func(worker, index int) PerformanceSample {
		action := "GetCallerIdentity"
		if (index/performanceClients+worker)%2 != 0 {
			action = "GetUser"
		}
		sample := PerformanceSample{Action: action}
		started := time.Now()
		if action == "GetCallerIdentity" {
			value, e := clients[worker].sts.GetCallerIdentity(workCtx, &sts.GetCallerIdentityInput{})
			sample.Passed = e == nil && value != nil && aws.ToString(value.Account) == p.fixture.bundle.Account && aws.ToString(value.UserId) == ids[0] && aws.ToString(value.Arn) == arns[0]
		} else {
			identity := (index / 2) % len(names)
			value, e := clients[worker].iam.GetUser(workCtx, &iam.GetUserInput{UserName: aws.String(names[identity])})
			sample.Passed = e == nil && value != nil && value.User != nil && aws.ToString(value.User.UserName) == names[identity] && aws.ToString(value.User.UserId) == ids[identity] && aws.ToString(value.User.Arn) == arns[identity]
		}
		sample.LatencyNS = time.Since(started).Nanoseconds()
		return sample
	}
	warmup := runPerformanceWorkload(workCtx, performanceClients*performanceWarmupPerClient, request)
	_, _, _, warmErrors := summarizePerformance(warmup)
	add("all-clients-warmup", warmErrors == 0)
	beforeIAM, beforeSTS, ready := checkHealth()
	add("warmup-complete-audit-control", ready)
	if !report.Passed {
		return
	}
	started := time.Now()
	report.Samples = runPerformanceWorkload(workCtx, performanceRequests, request)
	report.WallNS = time.Since(started).Nanoseconds()
	report.P50NS, report.P95NS, report.P99NS, report.Errors = summarizePerformance(report.Samples)
	add("all-measured-requests-correct", report.Errors == 0)
	afterIAM, afterSTS, ready := checkHealth()
	add("exact-public-measured-counters", ready && afterIAM.Counters.Requests == beforeIAM.Counters.Requests+5000 && afterSTS.Counters.Requests == beforeSTS.Counters.Requests+5000 && afterIAM.Counters.Succeeded == beforeIAM.Counters.Succeeded+5000 && afterSTS.Counters.Succeeded == beforeSTS.Counters.Succeeded+5000 && afterIAM.Counters.Rejected == beforeIAM.Counters.Rejected && afterSTS.Counters.Rejected == beforeSTS.Counters.Rejected)
	return
}

func performanceFileHash(path string) (string, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return "", err
	}
	defer root.Close()
	file, err := root.Open(filepath.Base(path))
	if err != nil {
		return "", err
	}
	defer file.Close()
	h := sha256.New()
	if _, err = io.Copy(h, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func runPerformanceWorkload(ctx context.Context, count int, request func(int, int) PerformanceSample) []PerformanceSample {
	samples := make([]PerformanceSample, count)
	var ready, done sync.WaitGroup
	ready.Add(performanceClients)
	done.Add(performanceClients)
	start := make(chan struct{})
	for worker := 0; worker < performanceClients; worker++ {
		go func(worker int) {
			defer done.Done()
			ready.Done()
			<-start
			// Each fixed worker executes its own bounded request sequence.
			for index := worker; index < count && ctx.Err() == nil; index += performanceClients {
				sample := request(worker, index)
				samples[index] = sample
			}
		}(worker)
	}
	ready.Wait()
	close(start)
	done.Wait()
	return samples
}

func summarizePerformance(samples []PerformanceSample) (int64, int64, int64, int) {
	values := make([]int64, len(samples))
	errors := 0
	for i, sample := range samples {
		values[i] = sample.LatencyNS
		if !sample.Passed || sample.LatencyNS <= 0 || (sample.Action != "GetUser" && sample.Action != "GetCallerIdentity") {
			errors++
		}
	}
	if len(values) == 0 {
		return 0, 0, 0, errors
	}
	sort.Slice(values, func(i, j int) bool { return values[i] < values[j] })
	percentile := func(p int) int64 { return values[(len(values)*p+99)/100-1] }
	return percentile(50), percentile(95), percentile(99), errors
}

func performanceBudgets(r PerformanceReport) bool {
	return len(r.Samples) == performanceRequests && r.Errors == 0 && r.P95NS > 0 && r.P95NS < int64(50*time.Millisecond) && r.RSSPeakKiB > 0 && r.RSSPeakKiB < 128*1024
}

func samplePerformanceRSS(ctx context.Context, pid int, audit *os.File, cancel context.CancelFunc) func() ([]PerformanceRSSSample, bool) {
	stop, done := make(chan struct{}), make(chan struct{})
	var samples []PerformanceRSSSample
	ok := true
	go func() {
		defer close(done)
		started := time.Now()
		ticker := time.NewTicker(50 * time.Millisecond)
		defer ticker.Stop()
		for {
			rss, err := performanceRSS(ctx, pid)
			info, statErr := audit.Stat()
			if err != nil || statErr != nil || info.Size() > performanceAuditLimit {
				ok = false
				cancel()
				return
			}
			samples = append(samples, PerformanceRSSSample{time.Since(started).Microseconds(), rss})
			select {
			case <-stop:
				return
			case <-ctx.Done():
				ok = false
				return
			case <-ticker.C:
			}
		}
	}()
	return func() ([]PerformanceRSSSample, bool) { close(stop); <-done; return samples, ok }
}
