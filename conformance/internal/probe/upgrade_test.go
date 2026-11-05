// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUpgradeRejectsIdenticalCopiesAndUnsafeInputs(t *testing.T) {
	root := t.TempDir()
	first, second := filepath.Join(root, "first"), filepath.Join(root, "second")
	for _, path := range []string{first, second} {
		if err := os.WriteFile(path, []byte("synthetic reviewed binary bytes"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, paths := range [][2]string{{first, second}, {first, first}, {"aervium-dev", first}, {first, root}, {first, "/does-not-exist/aervium-dev"}} {
		report := RunUpgrade(context.Background(), paths[0], paths[1])
		if report.Passed || len(report.Cases) != 1 || report.Cases[0].Name != "distinct-reviewed-binaries" {
			t.Fatal("non-distinct or unsafe binary accepted")
		}
		data, err := json.Marshal(report)
		if err != nil || strings.Contains(string(data), root) {
			t.Fatal("private input leaked")
		}
	}
}

func TestUpgradePublicIntegration(t *testing.T) {
	previous, current := os.Getenv("AERVIUM_PREVIOUS_SERVER"), os.Getenv("AERVIUM_UPGRADE_SERVER")
	if previous == "" || current == "" {
		t.Skip("two explicit reviewed Core executables required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	report := RunUpgrade(ctx, previous, current)
	if !report.Passed || len(report.Cases) != 120 || report.Endpoint != "" {
		for _, c := range report.Cases {
			if !c.Passed {
				t.Log(c.Name)
			}
		}
		t.Fatal("distinct-revision upgrade/rollback acceptance failed")
	}
	names := make(map[string]bool)
	for _, c := range report.Cases {
		if c.ID != "M1-RESET-001" || names[c.Name] {
			t.Fatal("ambiguous upgrade evidence")
		}
		names[c.Name] = true
	}
}
