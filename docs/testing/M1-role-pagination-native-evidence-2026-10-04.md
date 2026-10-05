# M1 role pagination native evidence — 2026-10-04

The full Core/SDK/operator lane passed at the maintainer-merged pair below,
including the fixed ListRoles pages and controlled deletion/replacement between
pages added by Conformance PRs #44 and #46. Independent review verifies exact Git
source blobs, complete declared tests, six fixed case inventories, toolchain/module
pins and both retrieved artifact/report digests. This is developer checkpoint
evidence; final release-candidate acceptance and M1/C1/C2 remain open.

## Exact candidates and provenance

| Input | Recorded value |
| --- | --- |
| Current Core | `1ff4247b8d06eb053ca4f219c3c38b3093bb6fbc`, merged [PR #43](https://github.com/gonz0w/bsdcloud-core/pull/43) |
| Conformance | `a677ede911714f4c3fda63d10e07e38cd91aee30`, merged [PR #46](https://github.com/gonz0w/bsdcloud-conformance/pull/46) |
| Earlier Core | `358c34b09c76031344c9ce579897ef0bab9cfef7`, reviewed role/session baseline from Core PR #11 |
| Full native run | [37248070492](https://github.com/gonz0w/bsdcloud-conformance/actions/runs/37248070492); both OS jobs passed |
| Report scope | `core-components-sdk-operator-reset-isolation-recovery-startup-upgrade` |
| Combined source-manifest SHA-256 | `4893e52b4106d605a42349af592b6e8a79ca73c3ae78a52f8f02e1b14232c65c` |
| Independently verified tracked files | 141 current Core, 139 Conformance, 115 earlier Core; 395 total |
| SDK go.sum SHA-256 | `8ddffdace44802f2c1985558c447aa8325cd0a65bc395e8afef15e4ef9338fa4` |
| SDK versions | Root v1.47.1 / IAM v1.64.1 / STS v1.51.1; Smithy v1.28.1 in the reviewed lock |

The [aggregate review summary](M1-role-pagination-native-evidence-2026-10-04.json) records exact artifact metadata,
retrieved ZIP/report hashes, executable/toolchain/image hashes, patches, tests and
skip boundaries. The source manifest covers the merged inputs before this
documentation change. The historical [earlier native checkpoint](M1-native-evidence-2026-10-04.md)
and [eleven-target fuzz record](M1-release-fuzz-evidence-2026-10-04.md) remain unchanged
and retain their older sources. Inventory comparison with native run 37156612455
and the passing local role-mutation report establishes unchanged ordered cases;
this new run establishes execution of the extended assertions.

## Reviewed results

| Evidence | FreeBSD amd64 | OpenBSD amd64 |
| --- | --- | --- |
| OS/patches | Kernel/userland 15.1-RELEASE-p4 / 15.1-RELEASE-p4 | 7.9; 30 syspatches, 001_xserver through 030_uidrange |
| Native Go | 1.27.1; verified archive | 1.27.1; verified archive |
| Current Core terminal tests | 192 pass | 192 pass |
| Earlier Core terminal tests | 157 pass | 157 pass |
| Core race tests | Current 192 and earlier 157 pass | Go race detector unsupported |
| Conformance terminal tests | 541 pass, six explicit integration skips; 547 total | 541 pass, same six skips; 547 total |
| SDK/diagnostic/private-audit cases | All 180 pass | All 180 pass |
| Same-binary process reset | All 60 pass | All 60 pass |
| Independent-fixture isolation | All 181 pass | All 181 pass |
| Lost-response recovery | All 77 pass | All 77 pass |
| Unprivileged startup rejection | All 170 pass | All 170 pass |
| Distinct-binary upgrade/rollback | All 120 pass | All 120 pass |
| Total separate client/operator cases | 788 pass | 788 pass |

The six ordinary Conformance integration skips comprise the five operator suites
executed separately above and TestPerformancePublicIntegration. Deferred performance
has no measured execution claim. Every declared top-level Test/Fuzz function is
present in the terminal outcomes; all six client/operator inventories match exactly.

The existing first-role-page case executes the complete three-role first/next/final
walk, complete known fields, omitted/maximum sizes, empty prefixes and cursor/filter/
action/upper-size rejection. It then obtains a fresh opaque cursor, deletes the
unseen temporary role, proves absence, creates a complete distinct-ID replacement
and resumes the original cursor unchanged. Surviving fields and next/final markers,
fresh current state and restoration to the original two roles all pass. The helper
makes 24 bounded calls, creates two temporary roles sequentially and keeps at most
three live roles. It adds no keys/policies/sessions or report cases.

Both BSDs also execute the role helper's independent scripted SDK regressions,
including failed/lost writes, stale/skipped/corrupt pages, reused IDs, preexisting
names, cleanup failure and caller cancellation. The full native lane retains the
23-operation wire guards, complete user paging, rejected-mutation state, session
and lifecycle assertions. Public cleanup, shutdown, protected fixture removal and
private audit redaction checks pass. Upgrade/rollback uses distinct native binary
hashes for both reviewed Core revisions; startup permission controls run unprivileged.
The Core checkout token remains on the GitHub host outside the guests.

## Acceptance boundaries

These results apply to the exact tested pair above. This evidence commit and later
squash/release revisions do not inherit exact-candidate execution. Intentional
final-candidate native/eleven-target fuzz selection and evidence review remain open.
The controlled role replacement proves one sequential scenario; additional
interleavings, snapshot semantics and AWS mutation equivalence remain separate.

The shared two-vCPU/4096-MiB VMs provide correctness evidence and do not meet the
approved dedicated two-vCPU/2-GiB performance environment. Dedicated amd64 performance
and AWS reference testing remain explicitly deferred. FreeBSD arm64 is cross-build
only; OpenBSD has no Go race execution claim. CLI dependency/workflows and release
artifact gates remain open. No AWS calls, CLI execution or provisioning occur.

Only allowlisted sanitized reports and aggregate facts cross the evidence boundary.
Raw assertions, responses, signing headers, credentials, bootstrap fixtures and
audit captures are excluded. Image/package hashes identify retrieved inputs; this
is not a reproducible patched disk, signed release attestation or SBOM.
