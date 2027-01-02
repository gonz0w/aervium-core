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
	check := func(t *testing.T, input string, status int, stdout, stderr string) {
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
	check(t, "", 1, "", bad)
	check(t, full, 0, success+"complete-profile\n", "")
	missing := strings.Replace(full, "profile=complete", "profile=absent", 1)
	check(t, missing, 1, "", "offline observation=committed-undelivered\n")
	registered := strings.Replace(missing, "account=complete", "account=absent", 1)
	check(t, registered, 1, "", "offline observation=registered-only\n")
	keyOnly := strings.NewReplacer("registration=complete", "registration=absent", "lifetime_count=1", "lifetime_count=0", "attempt_rows=1", "attempt_rows=0", "attempt_count=4", "attempt_count=0", "1760000000", "0").Replace(registered)
	check(t, keyOnly, 1, "", "offline observation=key-only\n")
	withoutKey := strings.NewReplacer("key=complete", "key=absent", "101112131415161718191a1b1c1d1e1f", "")
	empty := withoutKey.Replace(keyOnly)
	check(t, empty, 0, success+"installed-empty\n", "")
	// Keep key IDs and reservation metadata consistent with their own
	// phases so that only the gap in the provisioning sequence is at issue.
	t.Run("noncontiguous-phases", func(t *testing.T) {
		const recovery = "offline observation=recovery-required\n"
		for _, input := range []string{registered, missing, full} {
			check(t, withoutKey.Replace(input), 1, "", recovery)
		}
		for _, input := range []string{empty, keyOnly, registered, withoutKey.Replace(registered)} {
			profileOnly := strings.Replace(input, "profile=absent", "profile=complete", 1)
			check(t, profileOnly, 1, "", recovery)
		}
		for _, input := range []string{empty, keyOnly} {
			accountOnly := strings.Replace(input, "account=absent", "account=complete", 1)
			check(t, accountOnly, 1, "", recovery)
			check(t, strings.Replace(accountOnly, "profile=absent", "profile=complete", 1), 1, "", recovery)
		}
	})
	// Reservations survive outer rollback. A detached registration can have
	// zero through four, but an account requires all four even before delivery.
	for _, count := range []string{"0", "1", "2", "3", "5"} {
		t.Run("reservations-"+count, func(t *testing.T) {
			withCount := func(input string) string {
				return strings.Replace(input, "attempt_count=4", "attempt_count="+count, 1)
			}
			want := "offline observation=registered-only\n"
			if count == "5" {
				want = "offline observation=recovery-required\n"
			}
			check(t, withCount(registered), 1, "", want)
			check(t, withCount(missing), 1, "", "offline observation=recovery-required\n")
			check(t, withCount(full), 1, "", "offline observation=recovery-required\n")
		})
	}
	// No provisioning phase can override missing installation evidence.
	for _, name := range []string{"installation", "bindings", "catalog"} {
		t.Run(name, func(t *testing.T) {
			for _, input := range []string{empty, keyOnly, registered, missing, full} {
				for _, state := range []string{"absent", "invalid"} {
					changed := strings.Replace(input, name+"=complete", name+"="+state, 1)
					check(t, changed, 1, "", "offline observation=not-compatible\n")
					uncertain := strings.Replace(changed, "cleanup_confirmed=true", "cleanup_confirmed=false", 1)
					check(t, uncertain, 1, "", "offline observation=recovery-required\n")
					retained := strings.Replace(changed, "retained_failure=false", "retained_failure=true", 1)
					check(t, retained, 1, "", "offline observation=recovery-required\n")
				}
				check(t, strings.Replace(input, name+"=complete", name+"=unknown", 1), 1, "", "offline observation=recovery-required\n")
			}
		})
	}
	// A known catalog mismatch must not hide uncertainty about another
	// observation, even if the mismatch comes first in the input.
	t.Run("unknown-with-catalog-mismatch", func(t *testing.T) {
		for _, input := range []string{empty, full} {
			mismatch := strings.Replace(input, "catalog=complete", "catalog=invalid", 1)
			check(t, mismatch, 1, "", "offline observation=not-compatible\n")
			for _, field := range []string{"installation", "bindings", "key", "registration", "account", "profile"} {
				prefix := "\n" + field + "="
				before, rest, found := strings.Cut(mismatch, prefix)
				_, after, terminated := strings.Cut(rest, "\n")
				if !found || !terminated {
					t.Fatalf("missing observation field %s", field)
				}
				check(t, before+prefix+"unknown\n"+after, 1, "", "offline observation=recovery-required\n")
			}
		}
	})
	// Private evidence cannot stand in for the catalog classification.
	t.Run("private-catalog-input", func(t *testing.T) {
		const option = "pg_attver=18446744073709551615"
		for _, input := range []string{empty, full} {
			check(t, input+option+"\n", 1, "", bad)
			check(t, strings.Replace(input, "catalog=complete", "catalog="+option, 1), 1, "", bad)
			check(t, strings.Replace(input, "catalog=complete", "catalog=complete\ncatalog=invalid", 1), 1, "", bad)
		}
	})
	for _, tc := range [][2]string{
		{"cleanup_confirmed=true", "cleanup_confirmed=false"}, {"retained_failure=false", "retained_failure=true"},
		{"profile=complete", "profile=invalid"},
		{"watermark_nanoseconds=0", "watermark_nanoseconds=1000000000"},
		{"101112131415161718191a1b1c1d1e1f", "111112131415161718191a1b1c1d1e1f"},
	} {
		check(t, strings.Replace(full, tc[0], tc[1], 1), 1, "", "offline observation=recovery-required\n")
	}
	check(t, strings.NewReplacer("lifetime_count=1", "lifetime_count=2", "attempt_rows=1", "attempt_rows=2").Replace(full), 1, "", "offline observation=recovery-required\n")
	check(t, strings.Replace(full, "111111111111", "222222222222", 1), 1, "", "offline observation=not-compatible\n")
	for _, input := range []string{
		full + "key=complete\n", full + "private=secret\n", strings.Repeat("X", 4097),
		strings.Replace(full, "retained_failure=false\n", "", 1), strings.Replace(full, "false", "no", 1),
		strings.Replace(full, "profile=complete", "profile=private", 1),
		strings.Replace(full, "attempt_rows=1", "attempt_rows=4294967297", 1),
	} {
		check(t, input, 1, "", bad)
	}
	link := filepath.Join(filepath.Dir(path), "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	args[1] = link
	check(t, full, 1, "", bad)
	for _, extra := range []string{"--restore-target", "--observe"} {
		var diag bytes.Buffer
		if run(append(args, extra, path), bytes.NewReader(config), nil, &diag, &diag) != 2 {
			t.Fatal("accepted conflicting options")
		}
	}
}
