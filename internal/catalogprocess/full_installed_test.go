// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"testing"
)

// Entirely invented public metadata. This checks fixed source comparison only,
// without acquiring files, accounts, descriptors, sockets, processes or keys.
func fullInstalledPureBundle(t *testing.T) []byte {
	t.Helper()
	m := installedTestMap(t, installedBase(t)["bundle"])
	m["format"] = "aervium-catalog-full-launch"
	m["go"] = "1.27.5"
	tools := installedMap(m["tools"])
	for i, name := range installedToolNames {
		installedMap(tools[name])["path"] = fullInstalledToolPaths[i]
	}
	worker := installedMap(tools["worker"])
	worker["bytes"] = fullInstalledWorkerBytes
	worker["sha256"] = fullInstalledWorkerHash
	return installedTestWire(t, m)
}
func TestFullInstalledPureBindings(t *testing.T) {
	b := fullInstalledPureBundle(t)
	r, e := parseFullInstalledBundle(b, installedHash(b))
	if e != nil || r.tools[3].sha != fullInstalledWorkerHash || r.tools[3].bytes != fullInstalledWorkerBytes {
		t.Fatal("fixed full source profile rejected", e)
	}
	if _, e = parseInstalledBundle(b, installedHash(b)); e == nil {
		t.Fatal("full bundle admitted as legacy")
	}
	old := installedBase(t)["bundle"]
	if _, e = parseFullInstalledBundle(old, installedHash(old)); e == nil {
		t.Fatal("legacy bundle admitted as full")
	}
	for _, mutation := range []string{"format", "legacy_go", "previous_go", "previous_worker", "path", "worker_hash", "worker_bytes", "pin"} {
		t.Run(mutation, func(t *testing.T) {
			m := installedTestMap(t, b)
			worker := installedMap(installedMap(m["tools"])["worker"])
			switch mutation {
			case "format":
				m["format"] = "aervium-catalog-launch"
			case "legacy_go":
				m["go"] = "1.27.2"
			case "previous_go":
				m["go"] = "1.27.3"
			case "previous_worker":
				// The October full worker must fail even under the new Go label.
				worker["sha256"] = "9019958506067b4892c8172882ef2b24ff63407af3635ed443c8cdbc97358f0b"
				worker["bytes"] = 14485536
			case "path":
				worker["path"] = installedToolPaths[3]
			case "worker_hash":
				worker["sha256"] = installedWorkerHash
			case "worker_bytes":
				worker["bytes"] = fullInstalledWorkerBytes + 1
			}
			v := installedTestWire(t, m)
			pin := installedHash(v)
			if mutation == "pin" {
				pin = installedHash(old)
			}
			if _, e := parseFullInstalledBundle(v, pin); e == nil {
				t.Fatal("fixed binding substitution accepted")
			}
		})
	}
}
