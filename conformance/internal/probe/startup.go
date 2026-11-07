// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// RunStartup owns unprivileged lab processes and checks documented executable
// inputs, protected fixture creation and public SDK readiness. No Core imports.
func RunStartup(ctx context.Context, server string) (report Report) {
	report = Report{SDK: "root v1.47.1 / IAM v1.64.1 / STS v1.51.1", Passed: true}
	add := func(name string, ok bool) {
		report.Cases = append(report.Cases, Case{"M1-RESET-001", name, ok})
		report.Passed = report.Passed && ok
	}
	add("unprivileged-operator", os.Geteuid() != 0 && os.Getuid() == os.Geteuid())
	if !report.Passed {
		return
	}
	info, err := os.Stat(server)
	if !filepath.IsAbs(server) || err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		add("reviewed-executable-input", false)
		return
	}
	root, err := os.MkdirTemp("", "aervium-startup-")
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
	for _, name := range []string{"account-short", "account-nondigit", "iam-hostname", "sts-hostname", "iam-missing-port", "sts-invalid-port", "unknown-flag", "positional-argument", "temp-missing", "temp-file", "temp-no-write", "temp-no-search"} {
		runStartupCase(ctx, server, root, name, add)
	}
	return
}

func startupPorts() ([]string, bool) {
	a, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, false
	}
	defer a.Close()
	b, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, false
	}
	defer b.Close()
	return []string{a.Addr().String(), b.Addr().String()}, true
}

// A timeout, TLS error or unreachable network cannot stand in for refusal.
func startupPortClosed(ctx context.Context, address string) bool {
	dialer := net.Dialer{Timeout: time.Second}
	connection, err := dialer.DialContext(ctx, "tcp4", address)
	if connection != nil {
		_ = connection.Close()
	}
	return errors.Is(err, syscall.ECONNREFUSED)
}

// Count stdout without retaining any child response, fixture path or secret.
// Reject excessive output; WaitDelay also bounds inherited pipe lifetimes.
type startupOutput struct{ size int }

func (o *startupOutput) Write(data []byte) (int, error) {
	if len(data) > (64<<10)-o.size {
		o.size = 64 << 10
		return 0, io.ErrShortWrite
	}
	o.size += len(data)
	return len(data), nil
}

func runStartupCase(ctx context.Context, server, root, name string, add func(string, bool)) {
	check := func(label string, ok bool) { add(name+"-"+label, ok) }
	scratch, err := os.MkdirTemp(root, "case-")
	if err != nil {
		check("input-prepared", false)
		return
	}
	addresses, ok := startupPorts()
	if !ok {
		check("input-prepared", false)
		return
	}
	tmp := filepath.Join(scratch, "tmp")
	account, iamAddress, stsAddress := "000000000001", addresses[0], addresses[1]
	extra := []string{}
	exitCode := 1
	switch name {
	case "account-short":
		account = "00000000000"
	case "account-nondigit":
		account = "00000000000a"
	case "iam-hostname":
		iamAddress = "localhost:" + strings.Split(addresses[0], ":")[1]
	case "sts-hostname":
		stsAddress = "localhost:" + strings.Split(addresses[1], ":")[1]
	case "iam-missing-port":
		iamAddress = "127.0.0.1"
	case "sts-invalid-port":
		stsAddress = "127.0.0.1:65536"
	case "unknown-flag":
		extra = []string{"-unsupported-startup-option"}
		exitCode = 2
	case "positional-argument":
		extra = []string{"unexpected"}
	}
	prepared := true
	if name == "temp-file" {
		prepared = os.WriteFile(tmp, nil, 0o600) == nil
	} else if name != "temp-missing" {
		prepared = os.Mkdir(tmp, 0o700) == nil
	}
	if name == "temp-no-write" || name == "temp-no-search" {
		mode := os.FileMode(0o500)
		if name == "temp-no-search" {
			mode = 0o600
		}
		prepared = prepared && os.Chmod(tmp, mode) == nil
		// Actual denied creation under the same nonroot UID proves the permission
		// fault exists before launching the target; root cannot satisfy this suite.
		path, failure := os.MkdirTemp(tmp, "permission-control-")
		if failure == nil {
			_ = os.RemoveAll(path)
		}
		prepared = prepared && errors.Is(failure, syscall.EACCES)
		defer func() {
			// Restore traversal/write access on our private directory, not a file.
			_ = os.Chmod(tmp, 0o700) // #nosec G302 -- owner-only operator directory
		}()
	}
	check("input-prepared", prepared)
	if !prepared {
		return
	}
	args := []string{"-account", account, "-iam-listen", iamAddress, "-sts-listen", stsAddress}
	args = append(args, extra...)
	deadline, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(deadline, server, args...) // #nosec G204 -- explicit reviewed absolute operator binary
	output := &startupOutput{}
	cmd.Env = []string{"TMPDIR=" + tmp}
	cmd.Stdout, cmd.Stderr = output, io.Discard
	cmd.WaitDelay = time.Second
	err = cmd.Start()
	check("process-started", err == nil)
	if err != nil {
		return
	}
	err = cmd.Wait()
	var failure *exec.ExitError
	rejected := errors.As(err, &failure) && deadline.Err() == nil
	if rejected {
		status, valid := failure.Sys().(syscall.WaitStatus)
		rejected = valid && status.Exited() && status.ExitStatus() == exitCode
	}
	check("bounded-modeled-exit", rejected)
	check("no-readiness-output", output.size == 0)
	// Restore only our own input directory before checking for leaked fixtures.
	if name == "temp-no-write" || name == "temp-no-search" {
		_ = os.Chmod(tmp, 0o700) // #nosec G302 -- owner-only operator directory
	}
	absent := false
	if name == "temp-missing" {
		_, e := os.Lstat(tmp)
		absent = os.IsNotExist(e)
	} else if name == "temp-file" {
		stat, e := os.Lstat(tmp)
		absent = e == nil && stat.Mode().IsRegular() && stat.Size() == 0 && stat.Mode().Perm() == 0o600
	} else {
		entries, e := os.ReadDir(tmp)
		absent = e == nil && len(entries) == 0
	}
	check("no-residual-fixture", absent)
	check("iam-port-refused", startupPortClosed(ctx, addresses[0]))
	check("sts-port-refused", startupPortClosed(ctx, addresses[1]))
	// Each failure must permit an ordinary working launch on both exact ports.
	process, err := startOperatorProcess(ctx, server, scratch, "000000000001", addresses)
	check("same-ports-positive-start", err == nil &&
		process.fixture.bundle.IAMEndpoint == "https://"+addresses[0] &&
		process.fixture.bundle.STSEndpoint == "https://"+addresses[1])
	if err != nil {
		return
	}
	defer func() {
		check("positive-stop", process.stop(false))
		_, e := os.Lstat(filepath.Dir(process.path))
		check("positive-fixture-removal", os.IsNotExist(e))
		check("positive-iam-port-refused", startupPortClosed(ctx, addresses[0]))
		check("positive-sts-port-refused", startupPortClosed(ctx, addresses[1]))
	}()
	c := clientsForOperator(process.fixture)
	defer c.close()
	identity, err := c.sts.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	check("positive-bootstrap-sdk", err == nil && identity != nil && aws.ToString(identity.UserId) == process.fixture.bundle.UserID && aws.ToString(identity.Arn) == process.fixture.bundle.ARN)
	// Load already checks ownership/modes on all three fixture paths. Recheck the
	// documented fixture rather than reading private identity state.
	_, err = Load(process.path)
	check("positive-fixture-protected", err == nil)
}
