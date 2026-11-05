# Native M1 SDK acceptance

The manually dispatched **BSD native SDK acceptance** workflow (`bsd-smoke.yml`)
runs the locked Go SDK harness and operator checks on patched FreeBSD 15.1 and
OpenBSD 7.9 amd64. It replaces the shell-only M0 workflow with product evidence;
the shell/DCO checks still run. This is a manual trusted-candidate lane, with no
AWS calls and no automatic execution for pull requests.

The required `core_sha` input is a full 40-character trusted Core commit that
contains `tools/native-evidence.py`. The required `previous_core_sha` is a distinct
reviewed earlier Core revision; the default is approved Core PR #11 at
`358c34b09c76031344c9ce579897ef0bab9cfef7`. Conformance uses its own exact dispatch
commit. Core's runner verifies all staged source hashes, patches/reboots the
VM, checks Go archive hashes, runs both Core revisions and Conformance tests,
builds native executables, and runs all 180 SDK/diagnostic, 60 process-reset, 181
independent-fixture isolation, 77 response-recovery, 170 unprivileged startup and
120 upgrade/rollback operator cases through loopback TLS (788 total). The selected
Core candidate must contain the paired evidence runner and the Conformance
candidate must contain `cmd/reset-probe`, `cmd/isolation-probe`,
`cmd/recovery-probe`, `cmd/startup-probe` and `cmd/upgrade-probe`.
This paired lane fails if any required suite is missing. Private
audit redaction and process/fixture cleanup must pass before success is reported.

## Local checkpoint status — 2026-10-08

The [dated status](M1-local-native-status-2026-10-08.md) verifies FreeBSD completely
at merged Core `ecfa828` / Conformance `1f4563f`: 426 current / 157 earlier Core
ordinary and race outcomes, 68,276 Conformance passes with six declared integration
skips, and all 788 separate client/operator cases. OpenBSD failed in the SDK
phase without a usable command receipt and remains unqualified. The cause is
unclassified. The Core safe diagnostics correction requires maintainer review
before a bounded follow-up; a later complete report still needs independent
verification. Both local VM directories are removed and baseline hashes verified.
Earlier records below keep their historical sources. This does not transfer
older CLI/fuzz evidence or declare final M1/C1/C2 acceptance.

## Verified policy pagination refresh — 2026-10-05

[Native run 37325132333](https://github.com/gonz0w/aervium-conformance/actions/runs/37325132333) passes on patched FreeBSD 15.1
and OpenBSD 7.9 amd64 at maintainer-merged Core `9b5107ae0b720be6ab0f8667676220c711493b22` and
Conformance `39018882f5aeb9f930d7d08d739784d00a42f57c`. Earlier Core `358c34b09c76031344c9ce579897ef0bab9cfef7`
supplies the distinct upgrade/rollback binary. The [dated record](https://github.com/gonz0w/aervium-core/blob/9798aed020b89b57af9c13d339d15eba2f69f44b/docs/testing/M1-policy-pagination-native-evidence-2026-10-05.md)
and adjacent aggregate JSON preserve independently verified source, toolchain,
artifact/report/executable hashes and complete test/case inventories.

Per OS, 192 current Core tests, 157 earlier Core tests, 603 Conformance tests
and all 788 separate SDK/operator cases pass. Six explicit Conformance integration
skips comprise the five operator suites executed separately and deferred performance.
FreeBSD current/earlier Core race tests pass; OpenBSD race is unsupported.

This run executes the user- and role-policy pagination helpers from merged PRs
#49/#51, including exact three-name first/next/final pages, opaque cursor and size
checks, empty final results after temporary removal and complete original-policy
restoration. Each helper makes 23 bounded SDK calls and adds one temporary duplicate
read policy, without new users/keys/roles/sessions or permissions. Independent
scripted failure/cancellation regressions execute on both BSDs. All 180 primary
and 608 other operator cases retain ordered IDs/names/schema and SDK pins. Public
cleanup, shutdown, fixture removal and private audit checks pass. Older checkpoints
below keep their exact inputs. Final-candidate native/fuzz acceptance remains
separate; AWS reference and dedicated amd64 performance remain deferred.

## Verified role pagination refresh — 2026-10-04

[Native run 37248070492](https://github.com/gonz0w/aervium-conformance/actions/runs/37248070492) passes on patched FreeBSD 15.1
and OpenBSD 7.9 amd64 at maintainer-merged Core `1ff4247b8d06eb053ca4f219c3c38b3093bb6fbc` and
Conformance `a677ede911714f4c3fda63d10e07e38cd91aee30`. Earlier Core `358c34b09c76031344c9ce579897ef0bab9cfef7`
supplies the distinct upgrade/rollback binary. The [dated record](https://github.com/gonz0w/aervium-core/blob/6e17488982120bd4797eebc7254e20351cb4f3fb/docs/testing/M1-role-pagination-native-evidence-2026-10-04.md)
and adjacent aggregate JSON preserve independently verified source, toolchain,
artifact/report/executable hashes and exact test/case inventories.

Per OS, 192 current Core tests, 157 earlier Core tests, 541 Conformance tests
and all 788 separate SDK/operator cases pass. Six explicit Conformance integration
skips comprise the five operator suites executed separately and deferred performance.
FreeBSD current/earlier Core race tests pass; OpenBSD race is unsupported.

This run executes the fixed ListRoles pages and controlled unseen-role replacement
from merged PRs #44/#46, including complete survivor/replacement fields, distinct
IDs, next/final markers, fresh state and public restoration. The independent role
regressions execute on both BSDs. All 180 primary and 608 other operator cases
retain their ordered IDs/names, report schema and SDK pins. Public cleanup,
shutdown, fixture removal and private audit checks pass. The earlier checkpoint
below retains its exact sources. Final-candidate native/fuzz acceptance remains
separate; AWS reference and dedicated amd64 performance remain deferred.

## Verified merged-candidate checkpoint — 2026-10-04

[Native run 37232489276](https://github.com/gonz0w/aervium-conformance/actions/runs/37232489276)
passed on patched FreeBSD 15.1 amd64 and OpenBSD 7.9 amd64 at merged Core
`6103870188939e422aa22fe62979cbe3d27ab4dd` and Conformance
`97dfeec0b77b1fd773477b6aec9e44131c88497f`. Earlier reviewed Core
`358c34b09c76031344c9ce579897ef0bab9cfef7` supplied the distinct upgrade/rollback
binary. The [dated evidence record](https://github.com/gonz0w/aervium-core/blob/cfb5d6126065c19850c7d5d78852e6b571a23d85/docs/testing/M1-native-evidence-2026-10-04.md) and adjacent aggregate JSON in
[Core PR #38](https://github.com/gonz0w/aervium-core/pull/38) preserve independently
verified source manifests, fixed inventories, report/artifact/toolchain/executable
hashes and patch levels.

Per OS, 192 current Core tests, 157 earlier Core tests, 485 Conformance tests and
all 788 separate client/operator cases pass: 180 SDK/diagnostic/private-audit,
60 reset, 181 isolation, 77 recovery, 170 unprivileged startup and 120
upgrade/rollback. FreeBSD current/earlier Core race tests pass; OpenBSD race is
unsupported. Six explicit Conformance Go integration skips comprise the five
operator suites executed separately above and deferred performance.

All current 23-operation wire guards, decoded/raw errors, controlled user paging,
twenty-two rejected-mutation state cases, eight complete successful session
results and thirteen lifecycle field cases execute in the unchanged 180-case
inventory. Public cleanup, process shutdown, protected fixture removal and private
audit checks pass. Historical native records do not prove these later assertions;
this exact merged pair does. Later documentation/squash/release revisions require
their own exact-candidate evidence. Shared two-vCPU/4-GiB GitHub VMs do not meet
the dedicated performance environment; M1-PERF-001 remains deferred and open.

## One-time maintainer setup

Create a fine-grained GitHub token selecting **only** `gonz0w/aervium-core`, with
repository **Contents: read** (and GitHub's implicit Metadata: read). Set an
appropriate expiration and store it as `AERVIUM_CORE_READ_TOKEN` in
[Conformance Actions secrets](https://github.com/gonz0w/aervium-conformance/settings/secrets/actions).
The normal job token cannot check out the other private repository. Do not paste
the token into this repository, PRs, issues or chat.

The credential is confined to a presence check and the two Core checkout steps;
checkout uses `persist-credentials: false`. It is not forwarded in VM `envs` or
given to the native test process. Missing access fails explicitly and never
downgrades the lane to a shell-only or SDK-skipped pass.

## Local checkpoints

[Local verification](../engineering/local-ci.md) documents the default QEMU
path using Core's `tools/local-bsd.py`. It stages clean exact Conformance/current
Core/earlier Core commits and preserves patch/reboot, provenance, sanitization
and all 788 required operator cases. Local reports record their QEMU backend,
TCG acceleration and host architecture. An ARM Mac emulating AMD64 supplies
correctness evidence; dedicated performance remains deferred. Boot-check success
alone is not native product acceptance. Review exact final-candidate reports.

## Optional hosted run and review

The hosted workflow is a billable fallback. Its `allow_hosted` boolean defaults
to false; both jobs skip unless deliberately opted in.

```sh
gh workflow run bsd-smoke.yml --repo gonz0w/aervium-conformance \
  --ref <trusted-conformance-branch> -f core_sha=<exact-core-commit> \
  -f previous_core_sha=<reviewed-earlier-core-commit> -f allow_hosted=true
```

Review both OS reports attached to the workflow run. They record candidate
commits, OS/patch/package levels, retrieved package and baseline image digests,
verified Go archive hash, SDK versions/module-lock digest, binary hashes and
sanitized terminal test/case outcomes, including the separate process-reset
isolation, recovery, startup and upgrade/rollback reports plus all operator hashes. Only the exact
report JSON is uploaded for 30 days; package caches, SSH fixture keys, bootstrap
secrets, raw Go output, SDK response bodies and private audit records are not
artifacts. See
[Core's native evidence runbook](https://github.com/gonz0w/aervium-core/blob/main/docs/testing/native-bsd-identity.md)
for the implementation and provenance limits.

The upgrade report records both Core revisions and binary hashes plus the earlier
component/race outcomes and module digest. Both source trees are independently
verified. Equal product source/binary contents or changed dependency/toolchain
pins reject; see the [transition runbook](upgrade-rollback.md). The earlier
revision is checked out with the same existing Core-only read token and no
persisted credentials; no extra token permissions are needed.

The startup executable runs unprivileged, including explicit privilege dropping
in the root-controlled VMs. Verified executable copies and a private worker
directory avoid granting access to the build tree or forwarding its credentials.
See the [startup runbook](startup-rejection.md) for fault and port-observation
boundaries.

Go subtests use fixed descriptive identifiers for sanitized evidence. In
particular, endpoint-rejection cases retain their synthetic URL inputs but use
names such as `userinfo` and `query`, rather than copying URLs into test labels.
The evidence sanitizer continues to reject unsafe or credential-like labels.

Python 3.14 (FreeBSD), Python 3.13 (OpenBSD) and Git are VM test tools installed from the native package
repositories, with retrieved archive hashes recorded before tests. They add no
product runtime dependencies. Only verified tracked source files and the candidate manifest are transferred;
Git metadata, credentials and runner temporary files stay outside the VM.
VM action and upload-artifact references are full
commit pins. OpenBSD has no Go race-detector execution claim; FreeBSD race tests
run in addition to regular tests. FreeBSD arm64 remains cross-build-only.

A workflow's existence is not passing evidence. A Core-only native report does
not satisfy this SDK lane, and a pass on a PR branch does not prove a different
squash-merge/release SHA. Rerun the exact final candidates. Native success alone
does not close C1/C2: CLI, reference, failure/reset/isolation, release fuzz and
performance gates remain governed by the approved Core TDD.

## Patched same-source local qualification — 2026-10-09

[Core's verified aggregate](https://github.com/gonz0w/aervium-core/blob/96e63fd9b8ccc8493b68d84a12466eb5c511db35/docs/testing/M1-patched-local-qualification-2026-10-09.md) records both BSD lanes at merged
Core `5a92996` / Conformance `d6755fb` with Go 1.27.2, using reviewed security-only
earlier Core `61e714e`. Each OS passes 427/426 current/earlier Core tests,
68,276 SDK passes plus six expected skips and all 788 client/operator cases.
FreeBSD race suites pass; OpenBSD race is unsupported. Complete source/parent/
terminal/operator inventories, native binary hashes, VM removal and unchanged
baseline images are independently verified. OpenBSD's eight complete SDK groups
pass without deadline changes. The failed first preparation attempt remains
separate. This qualifies the selected C0 developer preview, pending evidence
review and personal testing; AWS reference, performance and released M1/C1/C2
acceptance remain open under the recorded deferrals.

The Aervium rename retains `BSDCLOUD_CORE_READ_TOKEN` as a fallback for the
optional native checkout workflow; no new secret is needed. See the [rename guide](https://github.com/gonz0w/aervium-core/blob/main/docs/engineering/aervium-rename.md).
