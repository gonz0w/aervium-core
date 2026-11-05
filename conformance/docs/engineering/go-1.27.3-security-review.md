# Go 1.27.3 security prerequisite — 2026-10-24

Conformance's required scan failed at adoption candidate
`87682f4b5de3ec0e29275dde0790c1ae6a5907cb`, before the full Go quality lane
completed. [The failed run](https://github.com/gonz0w/aervium-conformance/actions/runs/40125352133)
reports [GO-2026-6809](https://pkg.go.dev/vuln/GO-2026-6809) in
`crypto/x509.Certificate.Verify` with Go 1.27.2, reachable through the probe.
The official advisory identifies 1.27.3 as fixed on this release branch.
It rejects known compromised intermediate certificates in the remaining affected
trust-store cases. Reachability is not a demonstrated deployment exploit.

The owner approved this bounded prerequisite in
[issue #149](https://github.com/gonz0w/aervium-conformance/issues/149).
Update `.go-version`, root and development-tools Go module minimums and
`tools/go-artifacts.json` together. Core and Console already use this patch.
No third-party requirements, module sums, public contracts or scanner rules
change. Go retains BSD-3-Clause licensing; this is a local project pin, not an
Agent Temper platform or language requirement.

## Source and artifact checks

The [machine-readable record](go-1.27.3-security-review.json) retains hashes of
fresh official advisory and distribution metadata, all five archive pins and
actual Darwin executable checks. The metadata was fetched through verified
HTTPS from [the official feed](https://go.dev/dl/?mode=json&include=all) and
[advisory database](https://vuln.go.dev/ID/GO-2026-6809.json). All selected pins
also match Core's retained 1.27.3 artifact review; that comparison does not
substitute for the fresh checks described here.

The Darwin arm64 archive was fetched from go.dev with final origin dl.google.com.
Its SHA-256 matched the official feed before safe extraction into the isolated
worktree. All ten executable leaves in `bin/` and `pkg/tool/darwin_arm64/` passed
`codesign --verify --strict` before compiler execution, with Google LLC
`EQHXZ8M8AV` signing identity. No binary was re-signed or security configuration
changed. Primary and other worktree toolchains remain unchanged.

Rebuild staticcheck, govulncheck and gosec with this compiler and their unchanged
locked modules. Run the complete required CI gate on the signed candidate:
repository checks, SDK signing vectors, module verification, build/vet/security
analysis, ordinary/race tests, bounded fuzzing and BSD cross-builds. Preserve
batching, deadlines and assertions. Actual pass/fail evidence belongs in #149
and its PR; source preparation does not claim those checks have completed.

## Historical and native limits

Other platform archives have reviewed metadata only. Cross-builds do not prove
native execution. Preserve the October 9 Go 1.27.2 preview and all earlier
receipts exactly; they do not qualify a patched build. The
[personal-testing guide](../testing/maintainer-local-testing.md) distinguishes
its dated preview procedure from the current compiler. The separate deferred
performance harness keeps its historical toolchain contract; no mass version
replacement or performance qualification is part of this patch.

No new native/VM/AWS execution, personal acceptance, release or deployment is
authorized here. Restoring the vulnerable pin or suppressing the scanner is not
a substitute for passing the required gate and separate review.
