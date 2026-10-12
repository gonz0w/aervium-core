# M2 native identity owner: completion and copied-handle concurrency

Bounded qualification under [Core #189](https://github.com/gonz0w/aervium-core/issues/189)
and the approved [private-owner refinement](../milestones/M2-bootstrap-control-plane/live-identity-owner-v1.md).
Requirements: M2-ID-004 / M2-OPS-001/002. Broader [Core #106](https://github.com/gonz0w/aervium-core/issues/106),
held configuration/key [Core #107](https://github.com/gonz0w/aervium-core/issues/107) and
first-slice [Core #105](https://github.com/gonz0w/aervium-core/issues/105) acceptance remain open.

## Observable boundary

Both actual non-root roles run construction and retained revalidation separately,
each with five deterministic orders: caller cancellation before completion, copied
close before completion, caller cancellation plus eight copied closes, harmless
copied-operation overlap, and successful completion before termination. Twenty
workers use real kernel credentials, retained fixed source descriptors and all
eighteen installed `/usr/bin/getent` queries. The existing private fixture hook
pauses immediately before lifetime finish after all native checks; both fixed
product constructors supply nil hooks. No exported authority or runtime seam changes.

At the barrier, all eighteen commands have successful Wait states, the executor
has no pending child, the caller/lifetime remain active, and the operation lock
is held. Construction has exactly 38 guards; retained revalidation has 39.
Every source descriptor retains its original stat identity and CLOEXEC flag.
Copied revalidation rejects overlap without another guard, helper, source release
or invalidation of the original operation.

Earlier cancellation or copied close must mark the shared lifetime Invalidating
while retaining the descriptors. Neither close nor cleanup can complete before
the active operation finishes. Earlier termination permits no constructed owner
or successful retained revalidation. Harmless overlap and completion-first allow
the original operation to succeed while live; fresh copied revalidation adds one
guard and no helper. Completion-first then admits eight copied closers plus caller
cancellation. Explicit close alone preserves the original caller context.

All operations, copied closers and cancellation hooks are joined before worker
exit. The original source releaser runs once, only after every helper Wait state,
a cleared pending channel and canceled lifetime. All owned FDs return EBADF;
source/lifetime state is terminal and no global shutdown retention root is added.
Copied owner/source revalidation and inventory reject; repeated close cannot
release twice. A private fresh-context executor retry invokes one rejecting owner
guard and no helper, returns no observations and marks the executor unusable;
a second retry adds neither guard nor child. Root fixture parents verify worker
Wait/reap. These orders qualify native composition, not arbitrary scheduling or
a native race detector result.

## Candidate and verification

The [candidate receipt](M2-native-owner-completion-receipt-2026-10-11.json) binds
70 compiled source/tool pin inputs, independent byte-identical FreeBSD/amd64
CGO-disabled coverage builds and verified transfer. Fresh patched FreeBSD
15.1-RELEASE-p4 kernel/runtime/package identity and the official
[errata index](https://www.freebsd.org/releases/15.1R/errata/) are checked.
Dated source/license/advisory dispositions are reused only after identical
installed hashes and selected package manifests. No fresh advisory-text review
or source-to-installed-binary reproducibility claim is made.

The new matrix has 27 named passes across 20 non-root workers, with 360 installed
helper reaps. Selected owner regressions add 17 names, 16 workers, 144 installed
reaps and two initially uncertain synthetic children later drained: 44 names and
36 owner workers total. The older regression fixture's manual source close after
drain remains a historical limitation. No new unconfirmed-child qualification is asserted.

Run only this new native matrix and the selected owner regressions on the changed
candidate; successful unchanged native matrices remain historical evidence.
Focused host custody/localidentity race tests pass 380 names, with the standalone
synthetic child skipped. Required Go analysis and final foundation/lint/68 tooling
regressions/redacted secret checks qualify the packaged candidate separately.
PR/issue records link required CI for the exact signed head; shared custody
selects the existing full risk-sensitive lane.

All guest jobs succeed. Teardown verifies byte-for-byte registry restoration,
worker/synthetic child/getent/PostgreSQL absence, fixture/binary/cache removal,
QEMU reap, loopback listener closure, ephemeral key deletion and unchanged baseline.
Failed/skipped/historical evidence remains authoritative for its own candidate.
Direct worker exits do not aggregate native coverage.

## Remaining scope

Arbitrary native scheduling/race, real set-ID executable admission, later
credentials, exact cap success boundaries, unconfirmed Start/kill/read/deadline,
independent ACL/FS/ancestor-edge and construction/close faults remain separate.
No held config/key/target/lock/database/runtime acceptance or complete #106
qualification follows from this component. No public API, persistent format,
dependency, workflow or live-system change is introduced. AWS comparison and
measured AMD64 performance remain deferred.
