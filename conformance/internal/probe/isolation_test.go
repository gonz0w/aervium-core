// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestFixtureIsolationPublicIntegration(t *testing.T) {
	server := os.Getenv("AERVIUM_ISOLATION_SERVER")
	if server == "" {
		t.Skip("explicit Core executable required for operator integration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	report := RunIsolation(ctx, server)
	if !report.Passed || len(report.Cases) != 181 || report.Endpoint != "" {
		for _, c := range report.Cases {
			if !c.Passed {
				t.Log(c.Name)
			}
		}
		t.Fatal("full independent-fixture isolation acceptance failed")
	}
	names := make(map[string]bool)
	for _, c := range report.Cases {
		if c.ID != "IAM-ISOLATION-001" || names[c.Name] {
			t.Fatal("ambiguous isolation case evidence")
		}
		names[c.Name] = true
	}
}
