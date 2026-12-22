# M1 native BSD acceptance

The manually dispatched **BSD native product acceptance** workflow extends the
registered `bsd-smoke.yml`. It runs trusted, reviewed candidates in disposable
FreeBSD 15.1/OpenBSD 7.9 amd64 VMs. The default checkpoint path uses local QEMU;
the hosted Ubuntu workflow requires explicit `allow_hosted=true` opt-in. No physical lab
or cloud account is needed. This lane does not measure release performance.

Core alone executes native Go module verification, vet, unit/component suites,
FreeBSD race tests, native executable builds and the existing shell/DCO checks.
The component suite starts the actual loopback TLS listeners and checks unknown
CA rejection, 0700/0600 bootstrap ownership modes, shutdown cleanup and new
process credentials. OpenBSD has no Go race-detector execution claim. Arm64
remains a cross-build target.

The paired Conformance lane uses an exact Core commit and runs those checks plus
the independently locked SDK harness tests, native probe builds, all 180
SDK/diagnostic, 60 process-reset, 181 independent-fixture isolation, 77
response-recovery, 170 unprivileged startup and 120 upgrade/rollback operator cases
against native Core processes. The paired Conformance candidate must include `cmd/reset-probe`,
`cmd/isolation-probe`, `cmd/recovery-probe`, `cmd/startup-probe` and
`cmd/upgrade-probe`; missing or incomplete operator execution fails this updated
lane. It uses the existing
operator runner,
including its private audit redaction scan and shutdown/fixture
cleanup finalizer. The separate reset executable exercises SIGTERM and SIGKILL,
rebinds the same authorities with a new CA, checks modeled rejection of old
credentials and verifies fresh public state and operator-root cleanup. It covers
same-binary restart. A separate 120-case probe covers upgrade and rollback
between two reviewed product binaries after both SIGTERM and SIGKILL, reusing
the public reset assertions. Both source revisions and executable hashes must
differ; rollback discards identities rather than restoring persisted state. The
isolation probe runs two different-account processes and two same-account processes, with
bidirectional credential/token/key/marker rejection,
local ARN resolution, unchanged public reads and independent revocation/deletion
controls. The recovery probe sends signed truncated TLS requests, withholds
observed successful responses from the SDK, reconciles public reads and verifies
lost-key quota/non-redisclosure/deletion/rotation. It records these precise fault
boundaries rather than claiming every cancellation/RST ordering. A Core-only pass
cannot satisfy the complete SDK native gate. The startup probe covers twelve
invalid configuration/temporary-path/permission scenarios with 170 fixed checks,
normal bounded rejection, no readiness/fixture residue, post-exit ECONNREFUSED
on both ports and public SDK positive controls on the same ports. Root-controlled
VMs execute it as their existing nonroot nobody account with supplementary groups
cleared. Verified executable copies are read/execute-only in a traversable
staging parent; the worker/fixtures stay 0700/0600. Only TMPDIR is passed, with no
source tree, cache or checkout credential forwarded. Staging is removed before
accepting evidence. No claim of continuous observation of every transient TCP
bind during initialization is made.

## Reproducible inputs and evidence

Host staging requires clean tracked sources and records each candidate's full
commit SHA and SHA-256 of every tracked file. The guest verifies those files
before execution. Full SDK acceptance also requires a clean earlier Core checkout
via `--previous-core`. The historical Conformance workflow default was the role/session
revision `358c34b09c76031344c9ce579897ef0bab9cfef7` from Core PR #11. It supports all
23 scoped APIs and precedes the current diagnostics implementation. This is a
developer test baseline, not a released supported-upgrade matrix. Require different
product source and equal reviewed Go version/module-lock/archive pins. The current
verified tool wrapper runs the earlier native module verification, vet, component
tests and FreeBSD race tests, then builds both binaries with VCS metadata disabled.
Older bootstrap/build scripts are not executed. Record the earlier SHA, module
digest, tests/race outcomes and binary hash separately; equal executable hashes
reject. Changed dependency/toolchain pins require separate review.

The collector reads the selected Conformance checkout's direct SDK requirements
with `sh tools/go.sh mod edit -json` in that checkout. All six reports must name
the same root, IAM and STS versions in that order. A mismatch stops collection.
Verify the retained executable hash and [inspect its linked modules](../compatibility/M1-identity-probe.md)
before rebuilding from the selected sources. Keep any mismatched receipt with
its original revision. A corrected build needs its own evidence.

The [current Go toolchain](../engineering/go-1.27.5-security-review.md) uses the archives in
`tools/go-artifacts.json`. The bootstrap verifies their SHA-256.
It has no matching earlier-product native qualification here. Previous native
evidence below remains historical; do not reuse an older toolchain pair as
patched-build evidence or execute a new fixture without its separate authority.

The historical default earlier revision above has Go 1.27.1 pins and cannot
be paired with the patched candidate. For the Go 1.27.2 local qualification,
select the reviewed security-only Core revision
`61e714ead7274d7d912cdb48f0d52fd20084393f` from Core #65 explicitly. Its product
sources precede the certificate correction; its compiler/module/archive pins
match the patched candidate. Record both exact revisions and distinct binaries.

The [hosted FreeBSD job](../engineering/ci-cd.md#gate-d--native-bsd-runtime-smoke)
uses FreeBSD action v1.6.0, builder 2.2.9, release `15.1-zfs` and anyvm 0.7.7.
It verifies the helper before first use and the disk and launch profile before
boot. Local QEMU retains FreeBSD builder 2.2.8. Both FreeBSD collectors require
a ZFS root before source transfer and after reboot. Check for
`root_filesystem` set to `zfs` in the host evidence.

Hosted OpenBSD retains action v1.4.8, builder 2.1.0 and anyvm 0.7.2.
The [collector](../../tools/native-evidence.py) checks the OS-specific helper
digest and records the baseline qcow2 digest and QEMU version. Hosted VMs use
snapshot mode, two vCPUs, 4096 MiB, no cache, no VNC-on-error and no workspace
sync/copyback. The host sends only verified tracked files and the input manifest
over SSH; Git metadata, runner temporary files and ignored fixtures stay out. The baseline digest describes the retrieved builder image; it does
not claim an upstream-signed image or a reproducible patched disk.

Preparation installs base security updates (pkgbase or freebsd-update as
appropriate on FreeBSD; syspatch after the boot-time kernel relink on OpenBSD)
and Python 3.14 (FreeBSD) / 3.13 (OpenBSD) plus Git as test tools. These package repositories change over time: the report records installed
versions and the SHA-256 of retrieved package archives before product execution
(archive basenames use reversible URL percent encoding),
rather than claiming fixed package builds. Python/Git are development tooling,
with PSF/GPL-2.0 licenses; neither enters the Core binary. Base updates use the
OS verifier: [FreeBSD update procedure](https://docs.freebsd.org/en/books/handbook/cutting-edge/)
and [OpenBSD syspatch](https://man.openbsd.org/syspatch). A bounded host SSH loop
requires a changed boot time after patching before tests run. Evidence includes
`uname -a`, `freebsd-version -ku` or `syspatch -l`, package versions, Go version
and archive hash, exact candidate commits, source-manifest digest, binary hashes,
terminal package/test outcomes, sanitized SDK/reset/isolation/recovery/startup/upgrade case
outcomes and all Conformance executable hashes. The reset report requires all 60
distinct passing cases, stable M1-RESET-001 IDs, positive controls, old-credential
denials and
teardown evidence. The isolation report similarly requires 181 distinct passing
IAM-ISOLATION-001 cases, both account arrangements and directions, positive
controls, non-expansion/unchanged-state checks and cleanup. Skipped, missing or
duplicate evidence cannot pass. The recovery report requires 77 distinct passing
IAM-ATOMIC-001 cases covering all eight pre/post-commit operation boundaries,
read reconciliation, secret non-redisclosure, quota, revocation and cleanup.
The startup report requires exactly all 170 named M1-RESET-001 assertions, including
actual unprivileged permission-fault controls and per-scenario positive controls.
The transition report requires all 120 distinct named M1-RESET-001 cases in both
directions and shutdown modes, old-credential/state rejection, positive controls
and cleanup. The combined full lane requires 788 cases.

Only the exact `.tools/native-report/<os>.json` is uploaded, for 30 days. Raw Go
test output is captured privately and discarded; assertion output is never
copied into evidence. SDK errors/endpoints/responses and raw audit records are
excluded. The operator runner additionally scans its private audit capture for
actual issued credentials and canaries before reporting success. SSH fixture
keys, package caches, temporary bootstrap files and `.tools/` as a whole are
never published. A failed setup, reboot, candidate hash, test or probe stops the
job without a passing artifact. This report is developer evidence, not a signed
release attestation or an SBOM.

## Local checkpoints

See [local verification](../engineering/local-ci.md) for runner setup and
`tools/local-bsd.py` commands. Local QEMU uses reviewed compressed and expanded
builder image hashes in `tools/local-bsd-images.json`, a private SSH configuration,
loopback forwarding and rotated guest keys. It does not run anyvm or modify the
maintainer's SSH configuration. Reports record `backend=local-qemu`, TCG,
host OS/architecture, QEMU version and exact image digests instead of claiming
an anyvm launch. Local guests use four vCPUs and 4096 MiB from the same
`LOCAL_VM_PROFILE` that supplies QEMU arguments and evidence metadata. Hosted
guests retain their two-vCPU/4096-MiB profile. Native source/package/test/operator
gates below remain the same.
Only after VM teardown and unchanged-baseline verification is a local report
published. A boot-only check is not product acceptance. AMD64 emulation on ARM
is correctness evidence and supplies no performance acceptance.

## Local OpenBSD SDK test groups

The [October 8 SDK partition correction](M1-openbsd-sdk-partitions-2026-10-08.md)
runs the complete SDK parent/fuzz inventory across eight deterministic groups
on local OpenBSD. Source hashes and compiler-listed parents must agree before
execution. Each nonempty group selects entire families with anchored names and
`-count=1`; the one-hour package, 75-minute command and four-hour guest deadlines
remain. Missing, unexpected, duplicate or failing outcomes reject acceptance.
Core, FreeBSD and hosted test selection stays unfiltered.

Review `sdk_test_shards` alongside the merged `conformance_tests`: require
`kind=all-parents-sharded`, `selection=sha256-parent-name-modulo`, `slots=8`,
the expected verified parent count and SHA-256, unique nonempty slot receipts,
each slot's expected parent count/hash, and matching terminal counts. Independently
reconstruct the name-to-slot assignment from the verified sources and require
the complete union and every child to belong to its assigned family. Then verify
the six operator reports and existing source, runtime, teardown and baseline
gates. A host inventory or synthetic selector check does not satisfy this lane.

The [reviewed partitioned checkpoint](M1-openbsd-partitioned-native-evidence-2026-10-08.md)
passes at Core `a5a4f68` / Conformance `48d9eee`: complete 139-parent/68,282-outcome
SDK inventory, all 788 operator cases, source hashes and VM/baseline cleanup are
independently verified. This is checkpoint evidence at those exact sources;
final release-candidate qualification remains separate.

## Local OpenBSD workspace capacity

The [October 8 OpenBSD workspace correction](M1-openbsd-workspace-capacity-2026-10-08.md)
places local candidate data in an owner-only persistent guest `/home` directory,
with a common-prefix directory alias preserving the transfer paths. It rejects
existing/broad/volatile paths and requires 4 GiB available before transfer.
`vm.guest_workspace` records fixed topology labels and numeric capacity only.
This avoids the builder's small root filesystem. The checkpoint above verifies
the correction at its recorded sources; final release-candidate qualification
remains separate. Hosted placement is unchanged.

## Optional hosted dispatch

Only after separate approval under the [execution policy](../policy/execution.md),
use the root workflow for Core component evidence:

```sh
gh workflow run bsd-smoke.yml --repo gonz0w/aervium-core --ref <trusted-branch> -f allow_hosted=true
```

The [combined repository](../../.github/configuration.md) retains the old Conformance
workflow as historical source. The root workflow accepts only `allow_hosted`
and supplies neither companion checkout. For the full SDK and operator suite,
use a separately authorized [paired local checkpoint](../engineering/local-ci.md#bsd-and-release-checkpoints)
with reviewed Conformance and earlier Core sources.

Review both OS artifacts and link their run/candidate provenance in the matrix.
Rerun full native evidence on the final release candidate; branch or squash
merge SHA changes invalidate an exact-candidate acceptance claim. Keep C1/C2
unclaimed until the remaining CLI, reset/isolation/failure, reference,
release-fuzz and performance gates in the approved TDD pass. Native jobs are
manual evidence lanes, not required PR statuses or automatic AWS tests.

Sanitized native reports retain complete terminal outcomes within a 32-MiB
envelope; oversized, malformed or non-object reports fail closed. The [capacity
investigation](local-native-cpu-capacity-2026-10-07.md) records the measured partial
SDK summary size and the paired fixture correction.

## Safe guest failure diagnostics

Caught guest exceptions emit only an allowlisted phase/category and optional numeric
errno; exception arguments, paths, commands and output are never exported. Local
guest-execution failures preserve a 0600 source-bound host receipt even if the
command receipt cannot be retrieved or validated. Its `failure` or guest
`diagnostic` may be null, while `host_diagnostic` identifies the host exception.
Null fields mean unavailable information, not zero failures or a deadline
classification. Failure still prevents a passing report. The [October 8 status](M1-local-native-status-2026-10-08.md)
records the actual unclassified OpenBSD failure that motivates this correction.

The [bootstrap follow-up](M1-openbsd-bootstrap-diagnostics-2026-10-08.md)
separates passing shell/DCO smoke from a DNS failure in Go bootstrap. The
`guest-foundation-smoke` phase covers shell smoke; `guest-toolchain-bootstrap`
covers the following Go bootstrap/version/module verification/vet commands.
Neither a passing focused diagnostic nor a failed setup qualifies product tests.

The Aervium rename retains `BSDCLOUD_CORE_READ_TOKEN` as a fallback for the
optional native checkout workflow; no new secret is needed. See the [rename guide](https://github.com/gonz0w/aervium-core/blob/main/docs/engineering/aervium-rename.md).
