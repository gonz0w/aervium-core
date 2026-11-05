// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func TestProcessResetRejectsUnsafeExecutableInput(t *testing.T) {
	for _, path := range []string{"aervium-dev", "/does-not-exist/aervium-dev", t.TempDir()} {
		report := RunProcessReset(context.Background(), path)
		if report.Passed || len(report.Cases) != 1 || report.Cases[0].Name != "reviewed-executable-input" {
			t.Fatal("unsafe executable input accepted")
		}
		data, err := json.Marshal(report)
		if err != nil || strings.Contains(string(data), path) {
			t.Fatal("private input leaked into report")
		}
	}
}

// The integration input is an explicit, separately reviewed Core binary. Normal
// unit CI skips this test; the native operator lane runs the executable directly.
func TestProcessResetPublicIntegration(t *testing.T) {
	server := os.Getenv("AERVIUM_RESET_SERVER")
	if server == "" {
		t.Skip("explicit Core executable required for operator integration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	report := RunProcessReset(ctx, server)
	if !report.Passed || len(report.Cases) != 60 {
		for _, c := range report.Cases {
			if !c.Passed {
				t.Log(c.Name)
			}
		}
		t.Fatal("full process-reset operator acceptance failed")
	}
}
