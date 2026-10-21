# Go 1.27.3 security patch — 2026-10-21

Core's required vulnerability check and Console's additional source scan found
[GO-2026-6809 / CVE-2026-111943](https://pkg.go.dev/vuln/GO-2026-6809) in
`crypto/x509.Certificate.Verify` with Go 1.27.2. The
[official advisory JSON](https://vuln.go.dev/ID/GO-2026-6809.json), published
2026-10-21, identifies 1.27.3 as fixed on this release branch: certificate
verification now refuses known compromised intermediate certificates in the
remaining affected trust-store cases. Symbol reachability is not a demonstrated
exploit of an Aervium deployment.

The [official release history](https://go.dev/doc/devel/release#go1.27.3) records
the 2026-10-19 x509 security release. The five existing platform URLs/SHA-256
pins are taken from the [official distribution feed](https://go.dev/dl/?mode=json).
The [machine-readable review](go-1.27.3-security-review.json) records those pins
and authenticated metadata digests. No third-party module versions/sums change;
the Go license remains BSD-3-Clause.

## Provenance and isolated use

Fetch metadata and archive using verified HTTPS from go.dev, with the archive's
final distribution origin dl.google.com. Check the full Darwin arm64 archive
SHA-256 against the official feed before extraction. Before executing any new
binary, verify every executable leaf in bin/ and pkg/tool/darwin_arm64/ with
`codesign --verify --strict`; all ten passed with Google LLC (EQHXZ8M8AV),
Developer ID Certification Authority and Apple Root CA. No binary was re-signed
and no security setting was changed. Other platform pins are reviewed metadata;
their downloads/native executions are not claimed.

Use an isolated task-local runtime and module/build caches. Rebuild the three
locked analyzers into a private output directory with the patched compiler;
shared primary-checkout toolchains/analyzers and other worktrees stay unchanged.
Update root, development-tools, worker/observer and standalone vector-generator
module minimums and current build/version checks together. Unsupported/mismatched
compiler or archive inputs still refuse.

## Historical and native boundary

Retain all prior security reviews, source citations, signed vectors, receipts and
candidate JSON byte-for-byte. Existing 1.27.2 native evidence does not qualify
1.27.3. FD/packet build/validator source and synthetic fixtures now require the
patched compiler; old candidate receipts cannot be silently reused as new build
proof, and no new native execution is admitted. The installed-launch parser,
fixed historical bundle contract/vectors and worker hash remain at their separate
reviewed 1.27.2 profile. They do not become current runtime or adapter authority.

Re-run the failed vulnerability checks and affected source/tests/builds with the
verified patch before publication/merge. Preserve the failing 1.27.2 scans and
all native/client/release limitations. Source/BSD cross-build passes do not
replace native execution, loaded authentication, ownership or cleanup evidence.
Restoring the vulnerable compiler or suppressing the scanner is not a release
workaround. No deployment, live account/authentication or machine-policy changes.
