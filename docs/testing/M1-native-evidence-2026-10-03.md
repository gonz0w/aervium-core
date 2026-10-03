# M1 native evidence — 2026-10-03

The full `M1-NATIVE-001` Core/SDK/operator lane passed on the merged candidates
below. Downloaded sanitized reports were checked against the local clean tracked
source manifest, module lock, pinned Go archive digests and individual outcomes.
This is developer evidence; C1/C2 and M1 completion remain unclaimed.

## Exact candidates

| Input | Recorded value |
| --- | --- |
| Core | `d1727e177a58bfe0cd5da01c4352fb3ddee1b676` (merged PR #15) |
| Conformance | `70aab7338a4de93edeaf68c2483d386b60ee2486` (merged PR #14) |
| Full native SDK/operator run | [37143915533](https://github.com/gonz0w/bsdcloud-conformance/actions/runs/37143915533), both OS jobs passed |
| Report scope | `core-components-sdk-operator` |
| Combined source-manifest SHA-256 | `58b98ad12885ac58c9e38a1d366be2a4893d31a6bacabacd24736917149427c7` |
| SDK `go.sum` SHA-256 | `8ddffdace44802f2c1985558c447aa8325cd0a65bc395e8afef15e4ef9338fa4` |
| SDK versions | Root v1.47.1 / IAM v1.64.1 / STS v1.51.1; Smithy v1.28.1 in the candidate lock |

The [machine-readable review summary](M1-native-evidence-2026-10-03.json)
preserves report/binary/toolchain/image hashes, patch levels and test counts.
Full report artifacts identify retrieved package archive hashes and individual
terminal outcomes; GitHub retains them for 30 days.

## Reviewed results

| Evidence | FreeBSD amd64 | OpenBSD amd64 |
| --- | --- | --- |
| OS/patches | Kernel and userland 15.1-RELEASE-p4 | 7.9; 30 syspatches, `001_xserver` through `030_uidrange`; guest verified no unapplied patches |
| Native Go | 1.27.1, verified archive | 1.27.1, verified archive |
| Python test tool | 3.14.7 | 3.13.14 |
| Core test outcomes | 165 passed | 165 passed |
| Core race test outcomes | 165 passed | Unsupported by Go on this target |
| Conformance test outcomes | 30 passed, including all ten endpoint rejection subtests | 30 passed, including all ten endpoint rejection subtests |
| SDK/operator cases | All 180 passed | All 180 passed |
| Retrieved package archive digests | 176 recorded | 11 recorded |

Both suites built the native Core and probe executables and exercised the real
loopback TLS process. Component tests cover CA rejection, bootstrap ownership
modes, shutdown cleanup and new-process credentials. The operator runner also
verified private runtime audit redaction, attempt/result pairing and process/
fixture cleanup before publishing success. Raw assertions, response bodies,
signing headers, credentials and audit records are excluded from the artifacts.
The Core checkout credential is confined to host checkout, outside the guest.

## Boundaries and remaining gates

These facts apply to the exact commits above. This documentation changes the
source tree after the tested Core revision; it and later squash/release commits
do not inherit exact-candidate acceptance. Rerun the full lane for the final
release candidate. See the [native runbook](native-bsd-identity.md) for input
verification, patch/reboot execution and provenance limits.

The recorded baseline image/package digests identify retrieved inputs, not a
reproducible patched disk. Reports are not signed release attestations or SBOMs.
FreeBSD arm64 remains cross-build-only. The two-vCPU/4096-MiB GitHub VMs do not
measure the approved two-vCPU/2-GiB FreeBSD performance budget.

The approved [TDD](../milestones/M1-compatibility-identity/TDD.md) still requires
pinned/reviewed CLI workflows, separately authorized bounded AWS reference
observations, complete process reset/upgrade/rollback and independent-fixture
isolation/lost-response scenarios, ten-minute release fuzz runs, measured
FreeBSD performance and reviewed operation/field/release traceability. Existing
component cases do not close all of those operator/release scenarios. No live
AWS execution is authorized by this evidence record.
