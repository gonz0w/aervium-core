// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

// The complete qualification profile has distinct fixed files and binaries.
// These are source/build comparisons only: neither this parser nor an observed
// manifest grants native ownership or replaces independent parent admission.
const fullChildBundlePath = "/usr/local/share/aervium-schema-full/launch-v1.json"
const fullChildSeedPath = "/usr/local/share/aervium-schema-full/seed-v1.json"
const fullChildTargetPath = "/var/run/aervium-schema-full/target-v1.json"
const fullInstalledWorkerHash = "9019958506067b4892c8172882ef2b24ff63407af3635ed443c8cdbc97358f0b"
const fullInstalledWorkerBytes = 14485536

var fullInstalledToolPaths = [5]string{
	"/usr/local/libexec/aervium-schema-full-controller-v1",
	"/usr/local/libexec/aervium-schema-full-owner-v1",
	"/usr/local/libexec/aervium-schema-full-observer-v1",
	fullChildWorkerPath, "/usr/bin/env",
}

func parseFullInstalledBundle(b []byte, pin string) (installedBundle, error) {
	m, e := installedObject(b, installedBundleLimits)
	if e != nil || !installedPinned(b, pin) || !installedKeys(m, "format", "version", "candidate", "go", "target", "tools", "packet_profile_sha256", "observer_budget_sha256", "dependency_receipt_sha256", "source_inventory_sha256", "notices_sha256") || installedText(m["format"]) != "aervium-catalog-full-launch" || !installedEquals(m["version"], 1) || !fixedHex(installedText(m["candidate"]), 40) || installedText(m["go"]) != "1.27.3" || installedText(m["target"]) != "freebsd/amd64" || !installedHashes(m, "packet_profile_sha256", "observer_budget_sha256", "dependency_receipt_sha256", "source_inventory_sha256", "notices_sha256") {
		return installedBundle{}, errInstalled
	}
	t := installedMap(m["tools"])
	if !installedKeys(t, installedToolNames[:]...) {
		return installedBundle{}, errInstalled
	}
	r := installedBundle{digest: pin, candidate: installedText(m["candidate"]), packet: installedText(m["packet_profile_sha256"]), observer: installedText(m["observer_budget_sha256"]), dependency: installedText(m["dependency_receipt_sha256"]), inventory: installedText(m["source_inventory_sha256"]), notices: installedText(m["notices_sha256"])}
	for i, name := range installedToolNames {
		row := installedMap(t[name])
		n, ok := installedInt(row["bytes"], 1, 33554432)
		if !ok || !installedKeys(row, "path", "bytes", "sha256", "source_receipt_sha256") || installedText(row["path"]) != fullInstalledToolPaths[i] || !installedHashes(row, "sha256", "source_receipt_sha256") {
			return installedBundle{}, errInstalled
		}
		r.tools[i] = installedTool{path: fullInstalledToolPaths[i], bytes: n, sha: installedText(row["sha256"]), receipt: installedText(row["source_receipt_sha256"])}
	}
	if r.tools[3].bytes != fullInstalledWorkerBytes || r.tools[3].sha != fullInstalledWorkerHash {
		return installedBundle{}, errInstalled
	}
	return r, nil
}

// Socket, seed identities, source linkage and target semantics are unchanged;
// the distinct full bundle was validated before this detached comparison.
func observeFullInstalledTarget(b []byte, bundle installedBundle, seed installedSeed) (installedTarget, error) {
	return observeInstalledTarget(b, bundle, seed)
}
