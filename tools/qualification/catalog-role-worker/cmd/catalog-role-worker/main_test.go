// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestPrivateEntryRejectsBeforeDial(t *testing.T) {
	for _, mode := range []string{"missing", "peer", "past", "future", "nonminimal", "overflow", "environment", "not-pipes"} {
		t.Run(mode, func(t *testing.T) {
			binary, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, binary, "-test.run=^TestEntryHelper$", "--", "private-entry-test", mode)
			cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C", "HOME="}
			if mode != "not-pipes" {
				cmd.Stdin = strings.NewReader("0123C")
			}
			output, err := cmd.CombinedOutput()
			if e, ok := err.(*exec.ExitError); !ok || e.ExitCode() != 1 || strings.Contains(string(output), "canary") {
				t.Fatalf("entry rejection %s: %v", mode, err)
			}
			if mode == "environment" && !strings.Contains(string(output), "\"kind\":\"error\"") {
				t.Fatal("bounded environment error missing")
			}
		})
	}
}
func TestEntryHelper(t *testing.T) {
	if len(os.Args) < 3 || os.Args[len(os.Args)-2] != "private-entry-test" {
		return
	}
	mode := os.Args[len(os.Args)-1]
	deadline := strconv.FormatInt(time.Now().Add(4*time.Second).UnixNano(), 10)
	peer := "aervium_runtime"
	switch mode {
	case "missing":
		os.Args = []string{os.Args[0]}
		os.Exit(execute())
	case "peer":
		peer = "private-peer-canary"
	case "past":
		deadline = strconv.FormatInt(time.Now().Add(-time.Second).UnixNano(), 10)
	case "future":
		deadline = strconv.FormatInt(time.Now().Add(6*time.Second).UnixNano(), 10)
	case "nonminimal":
		deadline = "0" + deadline
	case "overflow":
		deadline = "9223372036854775808"
	}
	os.Args = []string{os.Args[0], peer, deadline}
	os.Exit(execute())
}
