# M1 policy pagination native evidence — 2026-10-05

The full Core/SDK/operator lane passed at the maintainer-merged pair below,
including the ListUserPolicies and ListRolePolicies pagination helpers added
by Conformance PRs #49 and #51, alongside the earlier complete ListRoles checks.
Independent review verifies exact Git
source blobs, complete declared tests, six fixed case inventories, toolchain/module
pins and both retrieved artifact/report digests. This is developer checkpoint
evidence; final release-candidate acceptance and M1/C1/C2 remain open.

## Exact candidates and provenance

| Input | Recorded value |
| --- | --- |
| Current Core | `9b5107ae0b720be6ab0f8667676220c711493b22`, merged [PR #46](https://github.com/gonz0w/bsdcloud-core/pull/46) |
| Conformance | `39018882f5aeb9f930d7d08d739784d00a42f57c`, merged [PR #51](https://github.com/gonz0w/bsdcloud-conformance/pull/51) |
| Earlier Core | `358c34b09c76031344c9ce579897ef0bab9cfef7`, reviewed role/session baseline from Core PR #11 |
| Full native run | [37325132333](https://github.com/gonz0w/bsdcloud-conformance/actions/runs/37325132333); both OS jobs passed |
| Report scope | `core-components-sdk-operator-reset-isolation-recovery-startup-upgrade` |
| Combined source-manifest SHA-256 | `c61bc6a3461119c9c76c3b84b8f3dbf45ee03d09277fefffba7e1a586a356d6a` |
| Independently verified tracked files | 143 current Core, 145 Conformance, 115 earlier Core; 403 total |
| SDK go.sum SHA-256 | `8ddffdace44802f2c1985558c447aa8325cd0a65bc395e8afef15e4ef9338fa4` |
| SDK versions | Root v1.47.1 / IAM v1.64.1 / STS v1.51.1; Smithy v1.28.1 in the reviewed lock |

The [aggregate review summary](M1-policy-pagination-native-evidence-2026-10-05.json) records exact artifact metadata,
retrieved ZIP/report hashes, executable/toolchain/image hashes, patches, tests and
skip boundaries. The source manifest covers the merged inputs before this
documentation change. The historical [role pagination checkpoint](M1-role-pagination-native-evidence-2026-10-04.md)
and [eleven-target fuzz record](M1-release-fuzz-evidence-2026-10-04.md) remain unchanged
and retain their older sources. Inventory comparison with native run 37156612455
and the passing local role-policy report establishes unchanged ordered cases;
this new run establishes execution of the extended assertions.

## Reviewed results

| Evidence | FreeBSD amd64 | OpenBSD amd64 |
| --- | --- | --- |
| OS/patches | Kernel/userland 15.1-RELEASE-p4 / 15.1-RELEASE-p4 | 7.9; 30 syspatches, 001_xserver through 030_uidrange |
| Native Go | 1.27.1; verified archive | 1.27.1; verified archive |
| Current Core terminal tests | 192 pass | 192 pass |
| Earlier Core terminal tests | 157 pass | 157 pass |
| Core race tests | Current 192 and earlier 157 pass | Go race detector unsupported |
| Conformance terminal tests | 603 pass, six explicit integration skips; 609 total | 603 pass, same six skips; 609 total |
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

The existing first-policy-page and first-role-policy-page cases execute both new
policy helpers. Each checks three exact ordered first/next/final pages with
nonempty distinct opaque markers, omitted/maximum sizes, target/action/tamper
cursor rejection and 0/1001 bounds. Delete the one temporary policy, prove absence,
then resume the original second-page cursor unchanged and require an empty final
page. Each helper makes 23 bounded SDK calls and adds one duplicate of an existing
read policy, with at most three policies on its existing user or role. Original
names/documents are restored through public APIs without deleting/replacing them;
no new users/keys/roles/sessions or permissions are added. Original last-page and
wrong-action/target report cases remain intact.

Both BSDs execute all 29 scripted scenarios for each helper through the pinned SDK,
including failed/lost writes, preexisting names, wrong names/documents/pages,
repeated/missing/final markers, wrong error status, deletion/cleanup failure,
restoration corruption and caller cancellation. Cleanup uses a fresh twenty-second
context and still checks both originals after failures. The full lane also executes
the earlier fixed/controlled user/role paging, 23-operation wire guards,
rejected-mutation state, session and lifecycle assertions. Public cleanup, shutdown,
protected fixture removal and private audit redaction checks pass. Upgrade/rollback
uses distinct native binary hashes for both reviewed Core revisions; startup
permission controls run unprivileged.
The Core checkout token remains on the GitHub host outside the guests.

## Acceptance boundaries

These results apply to the exact tested pair above. This evidence commit and later
squash/release revisions do not inherit exact-candidate execution. Intentional
final-candidate native/eleven-target fuzz selection and evidence review remain open.
Policy end-cursor removal and controlled user/role replacement prove their bounded
sequential scenarios; additional interleavings, snapshot semantics and AWS mutation
equivalence remain separate. Omitted size on three policies proves admission, not
the exact default capacity of 100.

The shared two-vCPU/4096-MiB VMs provide correctness evidence and do not meet the
approved dedicated two-vCPU/2-GiB performance environment. Dedicated amd64 performance
and AWS reference testing remain explicitly deferred. FreeBSD arm64 is cross-build
only; OpenBSD has no Go race execution claim. CLI dependency/workflows and release
artifact gates remain open. No AWS calls, CLI execution or provisioning occur.

Only allowlisted sanitized reports and aggregate facts cross the evidence boundary.
Raw assertions, responses, signing headers, credentials, bootstrap fixtures and
audit captures are excluded. Image/package hashes identify retrieved inputs; this
is not a reproducible patched disk, signed release attestation or SBOM.
