// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"runtime"
	"time"

	"github.com/gonz0w/aervium-conformance/internal/probe"
)

func main() {
	server := flag.String("server", "", "absolute reviewed aervium-dev executable")
	smoke := flag.Bool("smoke", false, "functional workload only; never release acceptance")
	controlled := flag.Bool("controlled-load", false, "operator declares the dedicated VM has controlled competing load")
	flag.Parse()
	if *server == "" || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "Supply the reviewed executable with -server.")
		os.Exit(1)
	}
	runtime.GOMAXPROCS(2)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	report := probe.RunPerformance(ctx, *server, *smoke, *controlled)
	if err := json.NewEncoder(os.Stdout).Encode(report); err != nil {
		fmt.Fprintln(os.Stderr, "Cannot write the aggregate performance report.")
		os.Exit(1)
	}
	if !report.Passed {
		os.Exit(1)
	}
}
