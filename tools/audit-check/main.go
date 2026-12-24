// SPDX-License-Identifier: BSD-3-Clause

// Command audit-check verifies detached copies in trusted private directories.
package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"

	"github.com/gonz0w/aervium-core/internal/auditcopy"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

const usage = "usage: audit-check [--expect-pair FILE] ENV ACCOUNT FIRST LAST FILE... [(--against|--after-restore|--after-rotation) FILE...]\n" +
	"       audit-check --plan-drain ENV ACCOUNT FIRST LAST FILE..."

func separator(arg string) bool {
	return arg == "--against" || arg == "--after-restore" || arg == "--after-rotation"
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, out, diag io.Writer) int {
	var expected string
	drain := len(args) > 0 && args[0] == "--plan-drain"
	if drain {
		args = args[1:]
	} else if len(args) >= 2 && args[0] == "--expect-pair" && args[1] != "" {
		expected, args = args[1], args[2:]
	}
	if len(args) < 5 || slices.Contains(args, "--expect-pair") || slices.Contains(args, "--plan-drain") {
		fmt.Fprintln(diag, usage)
		return 2
	}
	w, ok := window(args[:4])
	paths := args[4:]
	split := slices.IndexFunc(paths, separator)
	if !ok || split == 0 || split == len(paths)-1 || (split >= 0 && slices.ContainsFunc(paths[split+1:], separator)) {
		fmt.Fprintln(diag, usage)
		return 2
	}
	var other []string
	var action string
	if split >= 0 {
		switch paths[split] {
		case "--after-restore":
			action = "Restore"
		case "--after-rotation":
			action = "RotateWrappingKey"
		}
		paths, other = paths[:split], paths[split+1:]
	}
	if (expected != "" && action == "") || (drain && other != nil) {
		fmt.Fprintln(diag, usage)
		return 2
	}
	copies, ok := readSet(paths)
	if !ok {
		fmt.Fprintln(diag, "audit input rejected")
		return 1
	}
	if drain {
		plan, err := w.PlanDrain(copies)
		if err != nil {
			fmt.Fprintln(diag, "audit drain plan rejected")
			return 1
		}
		fmt.Fprintf(out, "pending=%d bytes=%d duplicates=%d batches=%d read_after=%d mutation_after=%d\n",
			plan.Unique, plan.Bytes, plan.Duplicates, len(plan.Batches), plan.ReadAfter, plan.MutationAfter)
		for i, batch := range plan.Batches {
			fmt.Fprintf(out, "batch=%d first=%d last=%d bytes=%d\n", i+1, batch.First, batch.Last, batch.Bytes)
		}
		return 0
	}
	if other == nil {
		counts, err := w.Check(copies)
		if err != nil {
			fmt.Fprintln(diag, "audit coverage rejected")
			return 1
		}
		fmt.Fprintf(out, "unique=%d duplicates=%d\n", counts.Unique, counts.Duplicates)
		return 0
	}
	recovered, ok := readSet(other)
	if !ok {
		fmt.Fprintln(diag, "comparison input rejected")
		return 1
	}
	if action != "" {
		var counts [2]auditcopy.Summary
		var err error
		var match string
		if expected != "" {
			data, ok := readFile(expected)
			if !ok {
				fmt.Fprintln(diag, "expected pair input rejected")
				return 1
			}
			end := bytes.IndexByte(data, '\n') + 1
			counts, err = w.CompareProposal(copies, recovered, action, [2][]byte{data[:end], data[end:]})
			match = " pair=matched"
		} else {
			counts, err = w.CompareRecovery(copies, recovered, action)
		}
		if err != nil {
			fmt.Fprintln(diag, "audit recovery rejected")
			return 1
		}
		fmt.Fprintf(out, "preserved=%d operation=%s appended=2 before_duplicates=%d after_duplicates=%d%s\n",
			counts[0].Unique, action, counts[0].Duplicates, counts[1].Duplicates, match)
		return 0
	}
	counts, err := w.Compare(copies, recovered)
	if err != nil {
		fmt.Fprintln(diag, "audit comparison rejected")
		return 1
	}
	fmt.Fprintf(out, "match unique=%d before_duplicates=%d after_duplicates=%d\n", counts[0].Unique, counts[0].Duplicates, counts[1].Duplicates)
	return 0
}

func window(args []string) (auditcopy.Window, bool) {
	var b statecontrol.Binding
	if len(args[0]) != 2*len(b.Environment) || len(args[1]) != len(b.Account) {
		return auditcopy.Window{}, false
	}
	if _, err := hex.Decode(b.Environment[:], []byte(args[0])); err != nil || hex.EncodeToString(b.Environment[:]) != args[0] || b.Environment == ([16]byte{}) {
		return auditcopy.Window{}, false
	}
	if _, err := strconv.ParseUint(args[1], 10, 64); err != nil {
		return auditcopy.Window{}, false
	}
	copy(b.Account[:], args[1])
	first, e1 := strconv.ParseUint(args[2], 10, 64)
	last, e2 := strconv.ParseUint(args[3], 10, 64)
	return auditcopy.Window{Binding: b, First: first, Last: last}, e1 == nil && e2 == nil && first > 0 && last >= first
}

func readSet(paths []string) ([]auditcopy.Copy, bool) {
	if len(paths) == 0 || len(paths) > auditcopy.MaxCopies {
		return nil, false
	}
	copies := make([]auditcopy.Copy, 0, len(paths))
	for _, path := range paths {
		name := filepath.Base(path)
		if !auditcopy.ValidName(name) {
			return nil, false
		}
		data, ok := readFile(path)
		if !ok {
			return nil, false
		}
		copies = append(copies, auditcopy.Copy{Name: name, Data: data})
	}
	return copies, true
}

// Ancestors must be trusted and stable. Reject links and special leaves, and
// cap the read even if the size changed between inspection and open.
func readFile(path string) ([]byte, bool) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > statecontrol.MaxExportBytes {
		return nil, false
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, false
	}
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		_ = f.Close()
		return nil, false
	}
	data, err := io.ReadAll(io.LimitReader(f, statecontrol.MaxExportBytes+1))
	closed := f.Close()
	return data, err == nil && closed == nil && int64(len(data)) == info.Size()
}
