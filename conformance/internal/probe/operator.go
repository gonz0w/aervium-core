// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// operatorProcess owns only an explicitly launched lab process and protected temp root.
// Credentials and private audit output are never returned in a case report.
type operatorProcess struct {
	cmd     *exec.Cmd
	done    chan error
	fixture Fixture
	path    string
	stopped bool
}

func (p *operatorProcess) stop(kill bool) bool {
	if p.stopped {
		return true
	}
	p.stopped = true
	signal := os.Signal(syscall.SIGTERM)
	if kill {
		signal = syscall.SIGKILL
	}
	_ = p.cmd.Process.Signal(signal)
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	select {
	case err := <-p.done:
		if !kill {
			return err == nil
		}
		var exited *exec.ExitError
		if !errors.As(err, &exited) {
			return false
		}
		status, ok := exited.Sys().(syscall.WaitStatus)
		return ok && status.Signaled() && status.Signal() == syscall.SIGKILL
	case <-timer.C:
		_ = p.cmd.Process.Kill()
		<-p.done
		return false
	}
}

func startOperatorProcess(ctx context.Context, server, root, account string, addresses []string) (*operatorProcess, error) {
	return startOperatorProcessConfigured(ctx, server, root, account, addresses, io.Discard, "")
}

func startOperatorProcessConfigured(ctx context.Context, server, root, account string, addresses []string, audit io.Writer, maxProcs string) (*operatorProcess, error) {
	args := []string{"-account", account}
	if len(addresses) == 2 {
		args = append(args, "-iam-listen", addresses[0], "-sts-listen", addresses[1])
	}
	// The executable is an explicit operator input, never a PATH lookup or shell.
	cmd := exec.Command(server, args...) // #nosec G204 -- reviewed absolute lab executable
	cmd.Env = []string{"TMPDIR=" + root}
	if maxProcs != "" {
		cmd.Env = append(cmd.Env, "GOMAXPROCS="+maxProcs)
	}
	cmd.Stderr = audit
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, errors.New("cannot open readiness pipe")
	}
	if err = cmd.Start(); err != nil {
		_ = stdout.Close()
		return nil, errors.New("cannot start lab process")
	}
	p := &operatorProcess{cmd: cmd, done: make(chan error, 1)}
	go func() { p.done <- cmd.Wait() }()
	ready := make(chan bool, 1)
	go func() {
		var info struct {
			BundlePath string `json:"bundle_path"`
		}
		decoder := json.NewDecoder(io.LimitReader(stdout, 64<<10))
		err := decoder.Decode(&info)
		// Do not let child output redirect the probe to an unrelated fixture.
		if err != nil || filepath.Dir(filepath.Dir(info.BundlePath)) != root || filepath.Base(info.BundlePath) != "credentials.json" {
			ready <- false
			return
		}
		fixture, err := Load(info.BundlePath)
		p.fixture, p.path = fixture, info.BundlePath
		ready <- err == nil && fixture.bundle.Account == account
	}()
	startup, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	select {
	case ok := <-ready:
		_ = stdout.Close()
		if ok {
			return p, nil
		}
	case <-startup.Done():
		_ = stdout.Close()
		// Join the decoder before touching its assigned fixture fields.
		<-ready
	}
	p.stop(true)
	return nil, errors.New("lab process readiness failed")
}

type operatorClients struct {
	iam       *iam.Client
	sts       *sts.Client
	bootstrap aws.Credentials
	stsFor    func(aws.Credentials) *sts.Client
	iamFor    func(aws.Credentials) *iam.Client
	close     func()
}

func clientsForOperator(f Fixture) operatorClients {
	client, bootstrap, closeClient := newClient(f)
	config := func(c aws.Credentials) aws.Config {
		return aws.Config{Region: f.bundle.Region, HTTPClient: client, RetryMaxAttempts: 1,
			Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return c, nil })}
	}
	stsFor := func(c aws.Credentials) *sts.Client {
		return sts.NewFromConfig(config(c), func(o *sts.Options) { o.BaseEndpoint = aws.String(f.bundle.STSEndpoint) })
	}
	iamFor := func(c aws.Credentials) *iam.Client {
		return iam.NewFromConfig(config(c), func(o *iam.Options) { o.BaseEndpoint = aws.String(f.bundle.IAMEndpoint) })
	}
	return operatorClients{
		iam: iamFor(bootstrap),
		sts: stsFor(bootstrap), bootstrap: bootstrap, stsFor: stsFor, iamFor: iamFor, close: closeClient,
	}
}
