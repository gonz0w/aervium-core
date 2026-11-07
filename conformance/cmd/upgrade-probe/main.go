// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/gonz0w/aervium-conformance/internal/probe"
)

func main() {
	server := flag.String("server", "", "absolute path to the reviewed aervium-dev executable")
	previous := flag.String("previous-server", "", "absolute path to the reviewed earlier aervium-dev executable")
	flag.Parse()
	if *server == "" || *previous == "" || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "Supply -server and -previous-server with the two reviewed executables.")
		os.Exit(1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	report := probe.RunUpgrade(ctx, *previous, *server)
	if err := json.NewEncoder(os.Stdout).Encode(report); err != nil {
		fmt.Fprintln(os.Stderr, "Cannot write the redacted upgrade/rollback report.")
		os.Exit(1)
	}
	if !report.Passed {
		os.Exit(1)
	}
}
