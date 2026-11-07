// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"errors"
	"io"
	"os"
	"testing"
	"time"
)

func TestStartupOutputIsBoundedWithoutRetainingBytes(t *testing.T) {
	output := &startupOutput{}
	if n, err := output.Write(make([]byte, 64<<10)); n != 64<<10 || err != nil {
		t.Fatal("bounded output rejected")
	}
	if n, err := output.Write([]byte{1}); n != 0 || !errors.Is(err, io.ErrShortWrite) {
		t.Fatal("excess output accepted")
	}
}

func TestStartupPublicIntegration(t *testing.T) {
	server := os.Getenv("AERVIUM_STARTUP_SERVER")
	if server == "" {
		t.Skip("explicit Core executable required for operator integration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	report := RunStartup(ctx, server)
	if !report.Passed || len(report.Cases) != 170 || report.Endpoint != "" {
		for _, c := range report.Cases {
			if !c.Passed {
				t.Log(c.Name)
			}
		}
		t.Fatal("unprivileged startup acceptance failed")
	}
	names := make(map[string]bool)
	for _, c := range report.Cases {
		if c.ID != "M1-RESET-001" || names[c.Name] {
			t.Fatal("ambiguous startup evidence")
		}
		names[c.Name] = true
	}
}
