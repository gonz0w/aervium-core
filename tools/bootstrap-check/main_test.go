// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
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
	const usage = "usage: bootstrap-check [--inventory DIR] [--restore-target FILE | --observe FILE] < config.json\n"
	for _, args := range [][]string{{"private"}, {"--restore-target"}, {"--restore-target", "a", "--restore-target", "b"}, {"--inventory", "--restore-target"}} {
		check(sample, args, nil, 2, "", usage)
	}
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
	const fixture = "testdata/restore-target.example.json"
	target, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	restore := []string{"--restore-target", fixture}
	const suffix = " restore_account=matched lexical_pairs=64\n"
	check(sample, restore, nil, 0, success+"skipped"+suffix, "")
	check(sample, append(inventory, restore...), nil, 0, success+"passed"+suffix, "")
	file := filepath.Join(dir, "private.json")
	args := []string{"--restore-target", file, "--inventory", "testdata"}
	const missing = "restore target requires a readable regular configuration file of at most 16384 bytes\n"
	check(sample, args, nil, 1, "", missing)
	write := func(data string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(strings.Repeat(" ", 16385))
	check(sample, args, nil, 1, "", missing)
	link := filepath.Join(dir, "link")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	write(string(target))
	check(sample, []string{"--restore-target", link}, nil, 1, "", missing)
	for _, tc := range []struct{ before, after, msg string }{
		{"111111111111", "222222222222", "account_id must match the source"},
		{"20001", "20005", ownerError},
		{"/recovery/var/db/aervium-profiles", long, "check control_dir and profile_dir against the derived file path limits"},
		{"/recovery/var/db/aervium-pg", "/var/backups", "database-data overlaps source backup"},
		{"/recovery/var/db/aervium-pg", "/var/backups/aervium/private", "database-data overlaps source backup"},
	} {
		write(strings.Replace(string(target), tc.before, tc.after, 1))
		check(sample, args, nil, 1, "", "restore target "+tc.msg+"\n")
	}
	write(strings.Replace(string(target), "/recovery/var/db/aervium-pg", "/var/backups/aervium2", 1))
	check(sample, args, nil, 0, success+"passed"+suffix, "")
	anchors := func(data []byte) [8]durableconfig.Target {
		t.Helper()
		config, err := durableconfig.Parse(data)
		if err != nil {
			t.Fatal(err)
		}
		targets, err := config.Targets()
		if err != nil {
			t.Fatal(err)
		}
		return targets
	}
	for _, src := range anchors(raw) {
		for _, dst := range anchors(target) {
			write(strings.Replace(string(target), dst.Path, src.Path, 1))
			check(sample, args, nil, 1, "", "restore target "+dst.Kind+" overlaps source "+src.Kind+"\n")
		}
	}
}
