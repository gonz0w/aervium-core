# M2 native identity owner: release failures and descriptor reuse

Bounded qualification under [Core #191](https://github.com/gonz0w/aervium-core/issues/191)
and the approved [private-owner refinement](../milestones/M2-bootstrap-control-plane/live-identity-owner-v1.md).
Requirements: M2-ID-004 / M2-KEY-002 / M2-OPS-001/002. Broader
[Core #106](https://github.com/gonz0w/aervium-core/issues/106), held configuration/key
[Core #107](https://github.com/gonz0w/aervium-core/issues/107) and first-slice
[Core #105](https://github.com/gonz0w/aervium-core/issues/105) acceptance remain open.

## Observable boundary

Both actual non-root roles exercise every leaf and raw ancestor descriptor across
the five fixed source chains: 3/3/3/3/4 nodes, sixteen total. Each position runs
separately during unpublished owner construction immediately after full source
admission, explicit copied close, retained revalidation and idle caller cancellation:
128 workers. A root fixture source probe verifies the fixed descriptor counts
and closes cleanly before workers run. No source path or identity override is used.

Construction faults close the selected FD at the private after-source barrier,
before inventory/plan/helper admission; no owner, plan, executor, helper or guard
escapes. Other modes first complete actual kernel/source admission and all eighteen
installed `/usr/bin/getent` queries with successful Wait states and 38 guards.
Retained revalidation adds one rejecting guard. Real leaf os.File.Close or raw
ancestor syscall.Close induces EBADF on the applicable cleanup path. No FD-allocating
work intervenes between the fault and first cleanup; no replacement closer masks
the original release behavior.

Cleanup attempts the remaining descriptors despite the selected failure. All
owned FD numbers return EBADF, source inventory/helper digest are cleared, source
state is closed/inactive and its cached release error remains fixed. The shared
owner returns shutdown required. Its release callback runs exactly once after
all successful helper Wait states, no pending child and canceled lifetime. In
construction/revalidation, source validation has already attempted the descriptor
release; the owner callback preserves its cached failure instead of repeating it.
Ordinary close/cancel invoke that source cleanup through the owner callback.

Only after cleanup is confirmed does the fixture reuse the exact failed numeric
FD slot for an unrelated root-directory descriptor with CLOEXEC. Eight copied
closers are joined; repeated owner/lifetime/source closes, revalidation and source
accessors preserve their terminal errors and cannot release twice. Fresh-context
executor retries return no observations or helper: first retry invokes one
rejecting guard and marks unusable; second adds no guard. Both fixed owner
constructors reject process shutdown before acquiring resources.

The unrelated descriptor retains its root directory device/inode/type and CLOEXEC
through copied operations and two garbage collections after fixture owner/counter
references are dropped. Exactly one strong lifetime root remains; its cached
shutdown survives another close after GC. The fixture explicitly closes only
its unrelated reused descriptor, verifies EBADF, and exits the worker. It never
manually closes failed sources, resets roots or repairs the production lifetime.
The parent verifies each worker's Wait/reap.

## Candidate and verification

The [candidate receipt](M2-native-owner-release-receipt-2026-10-11.json) binds
71 compiled source/tool pin inputs, independent byte-identical FreeBSD/amd64
CGO-disabled coverage builds and verified transfer. Fresh patched FreeBSD
15.1-RELEASE-p4 kernel/runtime/package provenance and official
[errata index](https://www.freebsd.org/releases/15.1R/errata/) observation are checked.
Dated source/license/advisory dispositions apply only after fresh identical
installed bytes and selected package manifests. No fresh advisory-text disposition
or independent source-to-installed-binary reproducibility is claimed.

The new matrix passes 173 names across 128 non-root workers and confirms 1,728
installed helper reaps. Selected owner regressions add 17 names, sixteen workers,
144 installed reaps and two initially uncertain synthetic children later drained:
190 names and 144 owner workers total. The older regression fixture's manual
source close after drain remains a historical limitation; this new matrix adds
no unconfirmed-child cleanup qualification.

Run only the changed release matrix and selected owner regressions; successful
unchanged native matrices remain historical evidence. Focused host custody/localidentity
race tests pass 380 names with the standalone synthetic child skipped. Required
Go analysis and final foundation/lint/68 tooling regressions/redacted secrets pass.
PR/issue records bind required full custody-risk CI to the exact signed head.

Every guest job succeeds. Teardown verifies original registries restored byte for
byte, worker/helper/PostgreSQL absence, fixture/binary/cache removal, QEMU reap,
loopback listener closure, ephemeral key deletion and unchanged baseline checksum.
All failed/skipped/historical receipts retain their candidate boundaries, including
a pre-freeze compiler rejection recorded in this receipt. Direct worker exits do
not aggregate native coverage or qualify a native race detector.

## Remaining scope

Unpublished owner failure after full source admission does not qualify partial
source acquisition/constructor faults. Bounded repeated owner cycles, independent
ACL/FS/ancestor-edge changes, later credentials, real set-ID executable admission,
exact cap boundaries and arbitrary scheduling/race remain separate. No unconfirmed
child, installed-helper misbehavior or exhaustive process-failure qualification
is introduced. Complete native owner/configuration/key/target/lock/database/runtime
acceptance remains open. No product code, public API, persistent format, dependency,
workflow or live-system change. AWS comparison and measured AMD64 performance remain deferred.
