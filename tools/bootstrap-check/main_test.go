// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBootstrapCheck(t *testing.T) {
	raw, err := os.ReadFile("../../docs/milestones/M2-bootstrap-control-plane/config-target-v1.example.json")
	if err != nil {
		t.Fatal(err)
	}
	sample := string(raw)
	inventory := []string{"--inventory", "testdata"}
	const success = "offline config=passed targets=8 provision_request=passed inventory="
	check := func(data string, args, env []string, status int, stdout, stderr string) {
		t.Helper()
		var out, diag bytes.Buffer
		if got := run(args, strings.NewReader(data), env, &out, &diag); got != status || out.String() != stdout || diag.String() != stderr {
			t.Fatalf("unexpected status or output (%d)", got)
		}
	}
	check(sample, nil, nil, 0, success+"skipped\n", "")
	check(sample, inventory, nil, 0, success+"passed\n", "")
	check(sample, []string{"private"}, nil, 2, "", "usage: bootstrap-check [--inventory DIR] < config.json\n")
	check(sample, nil, []string{"PGUNEXPECTED=private"}, 1, "", "remove environment variables starting with PG\n")
	long := strings.Repeat("/"+strings.Repeat("a", 250), 4) + "/private"
	for _, tc := range []struct{ before, after, message string }{
		{"account_id", "private", "check JSON syntax and required, unique v1 fields"},
		{"111111111111", "private", "check the account_id field"},
		{"18444", "18443", "check the listen field"},
		{"20001", "20002", "check the owners field"},
		{"20001", "20005", "check configured owner IDs, aliases and group memberships"},
		{"/var/log/aervium-export", "/var/db/aervium-state/private", "separate all eight directory targets, including the key file parent"},
		{"/var/db/aervium-profiles", long, "check control_dir and profile_dir against the derived file path limits"},
		{"/usr/local/etc/aervium-control", long, "shorten control_dir to fit the environment lock path"},
	} {
		check(strings.Replace(sample, tc.before, tc.after, 1), inventory, nil, 1, "", tc.message+"\n")
	}
	check(sample+strings.Repeat(" ", 16384), nil, nil, 1, "", "expected 1 to 16384 bytes of UTF-8\n")
	check(sample+"private", nil, nil, 1, "", "expected one JSON object without trailing data\n")
	dir := t.TempDir()
	bad := []string{"--inventory", dir}
	const unavailable = "check the three public inventory fixtures and their syntax\n"
	check(sample, bad, nil, 1, "", unavailable)
	if err := os.Symlink("private", filepath.Join(dir, "passwd.example")); err != nil {
		t.Fatal(err)
	}
	check(sample, bad, nil, 1, "", unavailable)
}
