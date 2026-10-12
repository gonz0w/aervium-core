# M2 native identity owner: repeated lifetimes and stale copies

Bounded qualification under [Core #193](https://github.com/gonz0w/aervium-core/issues/193)
and the approved [private-owner refinement](../milestones/M2-bootstrap-control-plane/live-identity-owner-v1.md).
Requirements: M2-ID-004 / M2-KEY-002 / M2-OPS-001/002. Broader
[Core #106](https://github.com/gonz0w/aervium-core/issues/106), held configuration/key
[Core #107](https://github.com/gonz0w/aervium-core/issues/107) and first-slice
[Core #105](https://github.com/gonz0w/aervium-core/issues/105) acceptance remain open.

## Observable boundary

Both actual non-root roles run separate explicit-close and idle-cancellation
workers under an exact RLIMIT_NOFILE of 64. Each of these four processes completes
one warm-up owner and 32 successive ordinary owners: 132 admissions, including
128 repeated lifetimes. The warm-up exercises the same checks before establishing
the stable open-FD baseline for persistent Go process/child-wait facilities.
No source path or identity override is used.

Every admission uses actual credentials, the sixteen retained descriptors across
five fixed source chains, and eighteen installed `/usr/bin/getent` queries. All
helper Wait states succeed and are reaped before authority escapes. Admission
runs 38 guards; fresh copied-owner revalidation succeeds at guard 39 without
another helper. Every ordinary release callback runs exactly once after all
successful Wait states, canceled lifetime and no pending child. Lifetime completion
and cancellation-hook completion are joined before the next admission. All sixteen
source FD numbers return EBADF before another owner is admitted or the worker exits.
Closed sources stay inactive with no release error; no shutdown root is created.
Explicit close preserves the original caller context; cancellation preserves its
`context.Canceled` result.

Every old copied owner, source and caller cancel callback remains retained until
the worker ends. While each later owner is live, exercise every earlier record:
require actual numeric FD reuse, cancel the old caller, repeat its owner/source
closes, reject owner/source revalidation and source inventory/digest access, and
confirm its original single release and completed hooks. After each old record,
the later owner's original descriptor identity and CLOEXEC, contexts, guard/helper
counts, pending-child state and zero release count must remain unchanged. Across
the four workers this performs 2,112 stale-record checks against live later owners.
It does not make a new executor-retry assertion.

A nonallocating F_GETFD scan of slots 0–63 must match the post-warm-up open-FD
mask after every cycle. Two garbage collections every eighth cycle and at the
end must preserve the mask and absence of shutdown roots. Final checks exercise
all retained terminal copies again. Source release and hook completion precede
worker exit; exit does not perform their cleanup. The root parent confirms all
four successful worker Wait/reaps. The 180-second per-worker fixture bound and
600-second selected-suite bound detect hangs; they do not change the existing
five-second product helper-sequence budget or establish a performance threshold.

## Candidate and verification

The [candidate receipt](M2-native-owner-cycles-receipt-2026-10-11.json) binds
72 compiled source/tool pin inputs, independent byte-identical FreeBSD/amd64
CGO-disabled coverage builds and verified transfer. Fresh patched FreeBSD
15.1-RELEASE-p4 kernel/runtime/package provenance and official
[errata index](https://www.freebsd.org/releases/15.1R/errata/) observation are checked.
Dated source/license/advisory dispositions apply only after fresh identical
installed bytes and selected package manifests. No fresh advisory-text disposition
or independent source-to-installed-binary reproducibility is claimed.

The new matrix passes seven names across four non-root workers and confirms
2,376 installed helper reaps. Selected owner regressions add seventeen names,
sixteen workers, 144 installed reaps and two initially uncertain synthetic children
later drained: 24 names and twenty owner workers total. The older regression
fixture's manual source close after drain remains a historical limitation; this
new matrix adds no unconfirmed-child cleanup qualification.

Run the changed repeated-lifetime matrix and selected owner regressions; successful
unchanged native matrices remain historical evidence. Focused host custody/localidentity
race tests pass 380 names with the standalone synthetic child skipped. Required
Go analysis and final foundation/lint/68 tooling regressions/redacted secrets pass.
PR/issue records bind required full custody-risk CI to the exact signed head.

Every guest job succeeds. Teardown verifies original registries restored byte for
byte, worker/helper/PostgreSQL absence, fixture/binary/cache removal, QEMU reap,
loopback listener closure, ephemeral key deletion and unchanged baseline checksum.
All failed/skipped/historical receipts retain their candidate boundaries. Direct
worker exits do not aggregate native coverage or qualify a native race detector.

## Remaining scope

These four bounded ordinary-success processes do not establish leak freedom for
arbitrary schedules, indefinite soak, native race detection, performance or
availability. Partial source acquisition, independent ACL/FS/ancestor-edge changes,
later credentials, real set-ID executable admission, exact cap boundaries and
arbitrary concurrent scheduling remain separate. No unconfirmed child,
installed-helper misbehavior or exhaustive process-failure qualification is
introduced. Complete native owner/configuration/key/target/lock/database/runtime
acceptance remains open. No product code, public API, persistent format, dependency,
workflow or live-system change. AWS comparison and measured AMD64 performance remain deferred.
