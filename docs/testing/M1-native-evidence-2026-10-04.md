# M1 native evidence — 2026-10-04

The full M1-NATIVE-001 Core/SDK/operator lane passed on the latest maintainer-merged
candidates below, including the expanded Query, pagination, rejected-state,
session and lifecycle field assertions. Both downloaded sanitized reports were
independently checked against Git blob SHA-256 source manifests, pinned toolchain
archives, module locks, declared test functions and exact fixed case inventories.
This is developer checkpoint evidence; M1 and released C1/C2 remain unclaimed.

## Exact candidates and provenance

| Input | Recorded value |
| --- | --- |
| Current Core | `6103870188939e422aa22fe62979cbe3d27ab4dd`, merged [PR #37](https://github.com/gonz0w/bsdcloud-core/pull/37) |
| Conformance | `97dfeec0b77b1fd773477b6aec9e44131c88497f`, merged [PR #38](https://github.com/gonz0w/bsdcloud-conformance/pull/38) |
| Earlier Core for upgrade/rollback | `358c34b09c76031344c9ce579897ef0bab9cfef7`, reviewed role/session baseline from Core PR #11 |
| Full native run | [37232489276](https://github.com/gonz0w/bsdcloud-conformance/actions/runs/37232489276); both OS jobs passed |
| Report scope | `core-components-sdk-operator-reset-isolation-recovery-startup-upgrade` |
| Combined source-manifest SHA-256 | `391fc96ed0755b7185cb5a39eac4595e73a12213dce96298a0de4f4cd56b5556` |
| Independently verified tracked files | 136 current Core, 135 Conformance and 115 earlier Core; 386 total |
| SDK go.sum SHA-256 | `8ddffdace44802f2c1985558c447aa8325cd0a65bc395e8afef15e4ef9338fa4` |
| SDK versions | Root v1.47.1 / IAM v1.64.1 / STS v1.51.1; Smithy v1.28.1 in the candidate lock |

The [machine-readable review summary](M1-native-evidence-2026-10-04.json) preserves
artifact metadata/digests, report/executable/toolchain/image hashes, patch levels,
test outcomes and skip boundaries. Exact report artifacts retain individual
sanitized test/case outcomes and retrieved package archive hashes for 30 days.
The inventory reference from [37156612455](https://github.com/gonz0w/bsdcloud-conformance/actions/runs/37156612455)
establishes unchanged case identities, not execution of the new assertions;
the current source manifest and this run establish that execution. The current
180-case inventory was also compared with the passing local SDK report.

## Reviewed results

| Evidence | FreeBSD amd64 | OpenBSD amd64 |
| --- | --- | --- |
| OS/patches | Kernel and userland 15.1-RELEASE-p4 | 7.9; 30 syspatches, 001_xserver through 030_uidrange; guest patch gate passed |
| Native Go | 1.27.1; verified archive | 1.27.1; verified archive |
| Current Core terminal tests | 192 pass | 192 pass |
| Earlier Core terminal tests | 157 pass | 157 pass |
| Core race tests | Current 192 and earlier 157 pass | Go race detector unsupported |
| Conformance terminal tests | 485 pass, six explicit integration skips; 491 total | 485 pass, same six skips; 491 total |
| Combined SDK/diagnostic/private-audit cases | All 180 pass | All 180 pass |
| Same-binary process reset | All 60 pass | All 60 pass |
| Independent-fixture isolation | All 181 pass | All 181 pass |
| Lost-response recovery | All 77 pass | All 77 pass |
| Unprivileged startup rejection | All 170 pass | All 170 pass |
| Distinct-binary upgrade and rollback | All 120 pass | All 120 pass |
| Total separate client/operator cases | 788 pass | 788 pass |

The ordinary Conformance Go run explicitly skips the five external-process
integration tests for reset, isolation, recovery, startup and upgrade; their
separate native executable suites above pass in full. The sixth skip is
TestPerformancePublicIntegration, whose explicit executable input is absent.
Performance is deferred and excluded from this lane's acceptance claim; the
skip cannot substitute for measured performance. Every declared top-level test
and all six fixed client/operator inventories were checked for completeness.

The SDK lane now executes the independent 23-operation success-envelope guard,
raw/decoded error checks, complete user pagination with controlled writes,
twenty-two direct IAM rejected-mutation state cases, complete results from eight
successful AssumeRole calls and the thirteen strengthened lifecycle field cases.
Their 180-case inventory is unchanged; all current assertions pass on both OSs.
Policy/token/revocation public effects remain independent from field predicates.

Both Core revisions built with matching module/toolchain pins and distinct
product contents and executable hashes. Upgrade/rollback exercised both
directions after SIGTERM and SIGKILL. Startup permission controls actually ran
unprivileged. Public cleanup, protected fixture removal, process shutdown and
private audit redaction/attempt-result checks passed. The Core checkout token
stayed on the GitHub host, outside guest test processes and artifacts.

## Acceptance boundaries

These results apply only to the exact candidates above. This evidence PR adds
documentation after the tested Core source; later documentation/squash/release
SHAs do not inherit exact-candidate execution. Final release acceptance requires
an intentional reviewed candidate and any required native refresh.

The two-vCPU/4096-MiB disposable GitHub VMs provide correctness evidence and do
not meet the approved dedicated two-vCPU/2-GiB FreeBSD performance environment.
The maintainer deferred that measurement; M1-PERF-001 remains open. FreeBSD
arm64 remains cross-build-only. OpenBSD has no race execution claim. Image and
retrieved package hashes identify inputs, rather than a reproducible patched
disk, signed release attestation or SBOM.

Raw Go assertion output, SDK response bodies/errors, credentials, signing headers,
bootstrap fixtures and audit captures are not published. Only allowlisted native
reports and this aggregate summary cross the evidence boundary. Historical dated
native/fuzz records and the eleven-target fuzz inventory remain unchanged.

Remaining supported-input/default and reference traceability, all eleven
sequential ten-minute fuzz targets against a final reviewed pair, CLI/dependency
review/workflows, separately authorized bounded AWS reference, release artifacts
and measured performance remain governed by the approved M1 TDD. This run makes
no AWS calls, installs no CLI and does not close M1 or released C1/C2 gates.
