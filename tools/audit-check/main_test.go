// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

func TestCommand(t *testing.T) {
	raw, err := os.ReadFile("../../docs/milestones/M2-bootstrap-control-plane/audit-record-vectors-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Vectors []struct {
			Line string `json:"record_ascii"`
		}
	}
	if json.Unmarshal(raw, &fixture) != nil || len(fixture.Vectors) < 6 {
		t.Fatal("missing vectors")
	}
	path := func(first, last int) string {
		return filepath.Join(t.TempDir(), fmt.Sprintf("audit-v1-%020d-%020d-0123456789abcdef0123456789abcdef.jsonl", first, last))
	}
	write := func(first, last int) string {
		p := path(first, last)
		var data strings.Builder
		for _, v := range fixture.Vectors[first-1 : last] {
			data.WriteString(v.Line)
		}
		if err := os.WriteFile(p, []byte(data.String()), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	a, b, c := write(1, 3), write(2, 4), write(1, 4)
	const env = "11111111111111111111111111111111"
	input := []string{env, "000000000001", "1", "4"}
	check := func(args []string, status int, stdout, stderr string) {
		t.Helper()
		var out, diag bytes.Buffer
		if got := run(args, &out, &diag); got != status || out.String() != stdout || diag.String() != stderr {
			t.Fatalf("status %d or output mismatch", got)
		}
	}
	check(append(input, b, a), 0, "unique=4 duplicates=2\n", "")
	drain := append([]string{"--plan-drain"}, input...)
	check(append(drain, b, a), 0, "pending=4 bytes=1839 duplicates=2 batches=1 read_after=0 mutation_after=0\nbatch=1 first=1 last=4 bytes=1839\n", "")
	check(append(drain, a), 1, "", "audit drain plan rejected\n")
	check(append(drain, a, "--against", c), 2, "", usage+"\n")
	check(append(drain, "--plan-drain", c), 2, "", usage+"\n")
	check(append(input, b, a, "--against", c), 0, "match unique=4 before_duplicates=2 after_duplicates=0\n", "")
	check(append(input, c, "--against", a), 1, "", "audit comparison rejected\n")
	check(append(input, a), 1, "", "audit coverage rejected\n")
	for flag, action := range map[string]string{"--after-restore": "Restore", "--after-rotation": "RotateWrappingKey"} {
		result := strings.NewReplacer("Provision", action, `"sequence":"5"`, `"sequence":"6"`).Replace(fixture.Vectors[5].Line)
		attempt := strings.NewReplacer("Provision", action, "success", "attempt", `"phase":"result"`, `"phase":"attempt"`, strings.Repeat("7", 32), strings.Repeat("8", 32)).Replace(fixture.Vectors[5].Line)
		tail := path(5, 6)
		if err := os.WriteFile(tail, []byte(attempt+result), 0600); err != nil {
			t.Fatal(err)
		}
		check(append(input, b, a, flag, tail, c), 0, "preserved=4 operation="+action+" appended=2 before_duplicates=2 after_duplicates=0\n", "")
		expected := filepath.Join(t.TempDir(), "expected.jsonl")
		bound := append([]string{"--expect-pair", expected}, input...)
		args := append(bound, b, a, flag, tail, c)
		check(args, 1, "", "expected pair input rejected\n")
		writePair := func(data string) {
			t.Helper()
			if err := os.WriteFile(expected, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
		}
		writePair(attempt + result)
		check(args, 0, "preserved=4 operation="+action+" appended=2 before_duplicates=2 after_duplicates=0 pair=matched\n", "")
		for _, bad := range []string{attempt, result, attempt + result + "private", strings.TrimSuffix(attempt+result, "\n"), strings.ReplaceAll(attempt+result, strings.Repeat("3", 32), strings.Repeat("9", 32))} {
			writePair(bad)
			check(args, 1, "", "audit recovery rejected\n")
		}
		check(append(bound, c, "--against", c), 2, "", usage+"\n")
		check(append(bound, c), 2, "", usage+"\n")
		check(append(input, c, flag, c), 1, "", "audit recovery rejected\n")
		check(append(input, c, flag, c, "--against", tail), 2, "", usage+"\n")
		check(append(input, c, flag), 2, "", usage+"\n")
	}
	for _, args := range [][]string{nil, input, append(input, "--against", a), append(input, a, "--against"),
		append(input, a, "--against", b, "--against", c), {env, "bad", "1", "4", c},
		{strings.Repeat("A", 32), input[1], "1", "4", c}, {env, input[1], "1", "18446744073709551616", c}} {
		check(args, 2, "", usage+"\n")
	}
	link, dir, large := path(1, 4), path(1, 4), path(1, 4)
	if err := os.Symlink(c, link); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(large, make([]byte, statecontrol.MaxExportBytes+1), 0600); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{link, dir, large, path(1, 4), "private-invalid-name"} {
		check(append(input, bad), 1, "", "audit input rejected\n")
		check(append(input, c, "--against", bad), 1, "", "comparison input rejected\n")
	}
	if err := os.WriteFile(c, []byte("private malformed body"), 0600); err != nil {
		t.Fatal(err)
	}
	check(append(input, a, b, "--against", c), 1, "", "audit comparison rejected\n")
}
