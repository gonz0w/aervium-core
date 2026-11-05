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
	flag.Parse()
	if *server == "" || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "Supply -server with the reviewed developer executable.")
		os.Exit(1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	report := probe.RunIsolation(ctx, *server)
	if err := json.NewEncoder(os.Stdout).Encode(report); err != nil {
		fmt.Fprintln(os.Stderr, "Cannot write the redacted isolation report.")
		os.Exit(1)
	}
	if !report.Passed {
		os.Exit(1)
	}
}
