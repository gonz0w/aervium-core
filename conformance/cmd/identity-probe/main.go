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
	roles := flag.Bool("roles", false, "include IAM and role/trust/session lifecycle suites")
	iam := flag.Bool("iam", false, "include the user/key/inline-policy lifecycle suite")
	diagnostics := flag.Bool("diagnostics", false, "include local operator health/counter/redaction checks")
	path := flag.String("bundle", "", "owner-only credentials.json from aervium-dev")
	flag.Parse()
	if *path == "" || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "Supply -bundle with a developer fixture path and optional -iam, -roles or -diagnostics.")
		os.Exit(1)
	}
	fixture, err := probe.Load(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	report := probe.Run(ctx, fixture)
	if *iam || *roles {
		iamReport := probe.RunIAM(ctx, fixture)
		report.SDK = iamReport.SDK
		report.Cases = append(report.Cases, iamReport.Cases...)
		report.Passed = report.Passed && iamReport.Passed
	}
	if *roles {
		roleReport := probe.RunRoles(ctx, fixture)
		report.SDK = roleReport.SDK
		report.Cases = append(report.Cases, roleReport.Cases...)
		report.Passed = report.Passed && roleReport.Passed
	}
	if *diagnostics {
		diagnosticReport := probe.RunDiagnostics(ctx, fixture)
		report.SDK = diagnosticReport.SDK
		report.Cases = append(report.Cases, diagnosticReport.Cases...)
		report.Passed = report.Passed && diagnosticReport.Passed
	}
	if err := json.NewEncoder(os.Stdout).Encode(report); err != nil {
		fmt.Fprintln(os.Stderr, "Cannot write the redacted probe report.")
		os.Exit(1)
	}
	if !report.Passed {
		os.Exit(1)
	}
}
