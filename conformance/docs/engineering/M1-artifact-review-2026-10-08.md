# M1 selected-candidate artifact review — 2026-10-08

The [review receipt](M1-artifact-review-2026-10-08.json) refreshes the runtime
module/license and private CLI artifact review for maintainer-merged Core
`5d6557be17dd6d5e2557cb28b794ed8ddeee1bc0` and Conformance
`834c38450c8ac7f9889546c30065145af4e41a4d`. These are selected qualification
inputs. This review does not declare final native, client, fuzz, reference,
performance or M1/C1/C2 acceptance.

## Runtime sources and artifacts

All 536 tracked files in current Core, Conformance and earlier Core were compared
with clean checkouts and exact Git blobs: 169, 252 and 115 files respectively.
The earlier revision remains `358c34b09c76031344c9ce579897ef0bab9cfef7` for the
separate native upgrade/rollback gate. Original module locks remain unchanged.

Both host executables were rebuilt with pinned Go 1.27.1 on Darwin arm64.
Their build metadata names the current candidate commits with
`vcs.modified=false`; binary and metadata SHA-256 values are recorded. Core
links no third-party runtime modules. The client workflow helper links ten
AWS/Smithy modules, including Smithy v1.28.2 and credentials v1.20.6.

The complete selected Conformance graph contains fourteen non-root modules.
All fourteen retrieved modules have verified Apache-2.0 license files; module
and go.mod sums plus license hashes are recorded. Four declared modules—IMDS,
signin, SSO and SSOOIDC—are absent from the helper's linked module inventory.
Their source archives were retrieved as data for license review. No discovery
provider was enabled or new runtime dependency adopted. Go module-cache
verification passed.

Pinned govulncheck v1.8.0 completed source/symbol scans of both candidates using
`https://vuln.go.dev`, database timestamp `2026-10-07T14:10:51Z`. Both returned
zero reachable findings. This is a dated, scoped result; it does not assess
every development analyzer's transitive dependency or every native OS package.
Existing required CI supplies static/security checks; this artifact review
does not repeat the ordinary/race/fuzz suites or replace their execution records.

## Official CLI artifact and retained scope

The cached Linux x86_64 CLI 2.37.7 ZIP, detached signature, public key and
third-party notices match the approved hashes. GPG reverified the signature
against the approved AWS CLI Team fingerprint. The ZIP retains 7,590 file
members; all 65 recorded ELF member sizes and SHA-256 values match. This static
review executes neither the installer nor the CLI.

The [OSV query API](https://google.github.io/osv.dev/api/) was queried again for
the nineteen exact Python/build lock entries. The refreshed advisory IDs match
the prior inventory; only urllib3 has findings. The five distinct urllib3
advisories and their aliases remain unresolved. The receipt records exact IDs
and versions rather than implying that the whole distribution is cleared.

Maintainer approval in [Conformance #94](https://github.com/gonz0w/bsdcloud-conformance/pull/94)
continues to cover only unchanged private CLI use inside the qualified disposable
VM, with endpoint-only networking, verified TLS, explicit static fixture
credentials, command/output/resource limits and cleanup. Native/vendored build
provenance and complete license coverage remain unresolved. The unchanged
notices are retained. This review supplies no general installation,
redistribution or live AWS approval and does not clear the retained chunked-read
exposure described in the [isolated-use assessment](awscli-isolated-use-review.md).

## Remaining acceptance

The [native checkpoint status](../testing/M1-local-native-status-2026-10-08.md)
retains FreeBSD's verified earlier pair and OpenBSD's unclassified earlier
SDK-phase failure. New diagnostics and any subsequent execution have their own
source boundaries. Earlier CLI/SDK and eleven-target fuzz results likewise
retain their original inputs. Exact-candidate execution and final compatibility
report review remain separate from this artifact refresh.

AWS reference comparison remains deferred and must be revisited before M1
closure. No AWS account, credential or live request is used here. Dedicated
native AMD64 performance remains deferred; QEMU TCG cannot qualify that gate.
This receipt is a source/artifact inventory, not a complete distribution SBOM,
signed binary release attestation or milestone acceptance report.
