// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"encoding/json"
	"os"
	"testing"
)

// Exercise the installed reader with the recorded worker, independently of
// its compiled constants. The isolated build must not include its own receipt.
func TestFullInstalledBuildReceipt(t *testing.T) {
	data, err := os.ReadFile("../../docs/testing/M2-full-catalog-qualifier-worker-source-build-2026-12-13.json")
	if err != nil {
		t.Fatal(err)
	}
	var receipt struct {
		Go    string `json:"go"`
		Hash  string `json:"binary_sha256"`
		Bytes int64  `json:"binary_bytes"`
	}
	if err := json.Unmarshal(data, &receipt); err != nil {
		t.Fatal(err)
	}
	m := installedTestMap(t, fullInstalledPureBundle(t))
	m["go"] = receipt.Go
	worker := installedMap(installedMap(m["tools"])["worker"])
	worker["sha256"], worker["bytes"] = receipt.Hash, receipt.Bytes
	b := installedTestWire(t, m)
	if _, err := parseFullInstalledBundle(b, installedHash(b)); err != nil {
		t.Fatal("full reader rejected the recorded worker", err)
	}
}
