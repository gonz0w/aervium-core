// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gonz0w/bsdcloud-core/internal/devserver"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	account := flag.String("account", "000000000001", "12-digit developer account ID")
	iam := flag.String("iam-listen", "127.0.0.1:0", "literal loopback IAM IP:port")
	sts := flag.String("sts-listen", "127.0.0.1:0", "literal loopback STS IP:port")
	flag.Parse()
	if flag.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments")
	}
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{Cur: 0, Max: 0}); err != nil {
		return fmt.Errorf("cannot disable developer-process core dumps")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	server, err := devserver.Start(devserver.Config{Account: *account, IAMListen: *iam, STSListen: *sts, Audit: os.Stderr})
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "Developer probe only: identity state resets on restart; all 23 scoped IAM/STS operations are implemented; users, roles, keys and sessions are ephemeral.")
	var runErr error
	if err := json.NewEncoder(os.Stdout).Encode(server.Info); err != nil {
		runErr = fmt.Errorf("cannot report developer readiness")
	} else {
		select {
		case <-ctx.Done():
		case runErr = <-server.Errors:
		}
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := server.Close(shutdown); err != nil {
		return err
	}
	return runErr
}
