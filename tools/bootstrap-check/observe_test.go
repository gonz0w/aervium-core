// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestObserve(t *testing.T) {
	config, err := os.ReadFile("../../docs/milestones/M2-bootstrap-control-plane/config-target-v1.example.json")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("testdata/provision.example")
	if err != nil {
		t.Fatal(err)
	}
	full := string(raw)
	path := filepath.Join(t.TempDir(), "private")
	args := []string{"--observe", path, "--inventory", "testdata"}
	check := func(input string, status int, stdout, stderr string) {
		t.Helper()
		if input != "" {
			if err := os.WriteFile(path, []byte(input), 0600); err != nil {
				t.Fatal(err)
			}
		}
		var out, diag bytes.Buffer
		if got := run(args, bytes.NewReader(config), nil, &out, &diag); got != status || out.String() != stdout || diag.String() != stderr {
			t.Fatalf("unexpected observation result for status %d", status)
		}
	}
	const success = "offline config=passed targets=8 provision_request=passed inventory=passed observation="
	const bad = "check the detached provisioning observation\n"
	check("", 1, "", bad)
	check(full, 0, success+"complete-profile\n", "")
	missing := strings.Replace(full, "profile=complete", "profile=absent", 1)
	check(missing, 1, "", "offline observation=committed-undelivered\n")
	registered := strings.Replace(missing, "account=complete", "account=absent", 1)
	check(registered, 1, "", "offline observation=registered-only\n")
	keyOnly := strings.NewReplacer("registration=complete", "registration=absent", "lifetime_count=1", "lifetime_count=0", "attempt_rows=1", "attempt_rows=0", "attempt_count=4", "attempt_count=0", "1760000000", "0").Replace(registered)
	check(keyOnly, 1, "", "offline observation=key-only\n")
	empty := strings.NewReplacer("key=complete", "key=absent", "101112131415161718191a1b1c1d1e1f", "").Replace(keyOnly)
	check(empty, 0, success+"installed-empty\n", "")
	for _, tc := range [][2]string{
		{"cleanup_confirmed=true", "cleanup_confirmed=false"}, {"retained_failure=false", "retained_failure=true"},
		{"profile=complete", "profile=invalid"}, {"catalog=complete", "catalog=unknown"},
		{"attempt_count=4", "attempt_count=3"}, {"attempt_count=4", "attempt_count=5"},
		{"watermark_nanoseconds=0", "watermark_nanoseconds=1000000000"},
		{"101112131415161718191a1b1c1d1e1f", "111112131415161718191a1b1c1d1e1f"},
	} {
		check(strings.Replace(full, tc[0], tc[1], 1), 1, "", "offline observation=recovery-required\n")
	}
	check(strings.NewReplacer("lifetime_count=1", "lifetime_count=2", "attempt_rows=1", "attempt_rows=2").Replace(full), 1, "", "offline observation=recovery-required\n")
	check(strings.Replace(full, "111111111111", "222222222222", 1), 1, "", "offline observation=not-compatible\n")
	for _, input := range []string{
		full + "key=complete\n", full + "private=secret\n", strings.Repeat("X", 4097),
		strings.Replace(full, "retained_failure=false\n", "", 1), strings.Replace(full, "false", "no", 1),
		strings.Replace(full, "profile=complete", "profile=private", 1),
		strings.Replace(full, "attempt_rows=1", "attempt_rows=4294967297", 1),
	} {
		check(input, 1, "", bad)
	}
	link := filepath.Join(filepath.Dir(path), "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	args[1] = link
	check(full, 1, "", bad)
	for _, extra := range []string{"--restore-target", "--observe"} {
		var diag bytes.Buffer
		if run(append(args, extra, path), bytes.NewReader(config), nil, &diag, &diag) != 2 {
			t.Fatal("accepted conflicting options")
		}
	}
}
