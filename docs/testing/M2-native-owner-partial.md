# M2 native identity owner: partial source construction under FD exhaustion

Bounded qualification under [Core #195](https://github.com/gonz0w/aervium-core/issues/195)
and the approved [private-owner refinement](../milestones/M2-bootstrap-control-plane/live-identity-owner-v1.md).
Requirements: M2-ID-004 / M2-KEY-002 / M2-OPS-001/002. Broader
[Core #106](https://github.com/gonz0w/aervium-core/issues/106), held configuration/key
[Core #107](https://github.com/gonz0w/aervium-core/issues/107) and first-slice
[Core #105](https://github.com/gonz0w/aervium-core/issues/105) acceptance remain open.

## Observable boundary

Both actual non-root roles run sixteen isolated workers each, one for every
allocation-headroom count from zero through fifteen under exactly RLIMIT_NOFILE=64.
The fixed source factory needs sixteen retained descriptors for its five fixed
chains. Each worker first completes one ordinary owner using actual credentials,
fixed sources and eighteen installed `/usr/bin/getent` queries. This warm-up
primes persistent Go process/child-wait facilities and confirms ordinary source
cleanup and cancellation-hook completion before recording the stable open-FD mask.

After configuration/context preparation, the fixture records the post-warm-up
FD mask and opens unrelated root-directory descriptors with CLOEXEC until the
kernel returns EMFILE. Every filler FD is below 64, its identity is recorded,
and the full mask adds exactly the observed filler count to the baseline.
The fixture releases exactly the selected 0–15 fillers, checking their original
identity/CLOEXEC before close, and requires the corresponding exact mask delta.
This establishes allocation headroom from kernel-confirmed capacity rather than
assuming all 64 numeric slots are allocatable. No path/identity/source/close override
is used. The actual fixed native owner factory must match this filled mask at
before-source and reject before after-source, plan, executor, guard or helper
admission, returning no owner and the fixed ordinary rejection. No helper starts
in the failed construction.

At before-finish, the source factory's deferred partial cleanup has already
returned, but the owner lifetime has not finished or invoked its callback. No
source handle, plan or executor exists, the original context remains active,
and the full FD mask must equal the filled baseline. The owner lifetime callback
runs once after lifetime cancellation, with those fields still nil and the same
mask. This is a source-less owner callback; the fixture does not count individual
partial-source closes. Lifetime completion and cancellation-hook completion are
joined. Every formerly free numeric slot returns EBADF after failure, and no
shutdown root is created.

Repeated closes and rejected revalidation through an unpublished fixture owner
copy remain terminal. Later explicit caller cancellation cannot release again
or change the filled FD mask. Each filler must preserve its original identity
and CLOEXEC before the fixture explicitly closes it. The post-warm-up open-FD
mask is then restored. A fresh actual owner must complete all eighteen installed
queries, successful Wait/reaps, copied revalidation and ordinary sixteen-FD
cleanup. The failed unpublished copy remains terminal afterward. Two final garbage
collections must preserve the original mask and absence of shutdown roots.
Every source/lifetime/hook/filler cleanup completes before successful worker exit;
the root parent confirms all thirty-two worker Wait/reaps.

The 30-second per-worker and 600-second selected-suite fixture bounds detect hangs.
They do not change the five-second product helper-sequence budget or establish a
performance threshold. The nonallocating FD oracle scans slots 0–63 with F_GETFD.
Kernel-confirmed allocation-headroom counts and full masks qualify this ordinary-cleanup outcome; no
private source-acquisition barrier, acquired-source identity inventory, individual
syscall/error or partial-source close counter is observed.

## Candidate and verification

The [candidate receipt](M2-native-owner-partial-receipt-2026-10-11.json) binds
73 compiled source/tool pin inputs, independent byte-identical FreeBSD/amd64
CGO-disabled coverage builds and verified transfer. Fresh patched FreeBSD
15.1-RELEASE-p4 kernel/runtime/package provenance and official
[errata index](https://www.freebsd.org/releases/15.1R/errata/) observation are checked.
Dated source/license/advisory dispositions apply only after fresh identical
installed bytes and selected package manifests. No fresh advisory-text disposition
or independent source-to-installed-binary reproducibility is claimed.

The new matrix passes 35 names across thirty-two actual non-root workers.
Thirty-two failed constructions launch zero helpers. Warm-up and fresh admissions
complete 64 successful owners and 1,152 installed helper reaps. Selected owner
regressions add seventeen names, sixteen workers, 144 installed reaps and two
initially uncertain synthetic children later drained: 52 names and 48 owner
workers total. The older regression fixture's manual source close after drain
remains a historical limitation; this matrix adds no unconfirmed-child cleanup
qualification.

Run the changed partial-construction matrix and selected owner regressions;
successful unchanged native matrices remain historical evidence. Focused host
custody/localidentity race tests pass 380 names with the standalone synthetic
child skipped. Required Go analysis and final foundation/lint/68 tooling
regressions/redacted secrets pass. PR/issue records bind required full custody-risk
CI to the exact signed head.

Every guest job succeeds. Teardown verifies original registries restored byte for
byte, worker/helper/PostgreSQL absence, fixture/binary/cache removal, QEMU reap,
loopback listener closure, ephemeral key deletion and unchanged baseline checksum.
The first candidate passed thirty 1–15-slot workers and seventeen owner-regression
names but failed both zero-slot workers during fixture filler allocation. A separate
two-case diagnostic candidate reproduced those fixture failures and skipped its
standalone child entry point; it had only selected runtime hash/version checks,
not a full package check or acceptance qualification. Both candidates retain exact
source/binary/log digests and verified fixture/VM/listener/key/baseline teardown
in the receipt. The final fixture uses kernel-confirmed capacity. Earlier failed/
skipped/historical receipts retain their candidate boundaries. Direct
worker exits do not aggregate native coverage or qualify a native race detector.

## Remaining scope

This is ordinary confirmed cleanup through the fixed factory under sixteen bounded
headroom settings. Failed partial-source release, internal acquisition races,
arbitrary exhaustion schedules and indefinite soak remain separate. Independent
ACL/FS/ancestor-edge changes, later credentials, real set-ID executable admission,
exact cap boundaries and unconfirmed process failures remain open. No installed
helper misbehavior or exhaustive process-failure qualification is introduced.
Complete native owner/configuration/key/target/lock/database/runtime acceptance
remains open. No product code, public API, persistent format, dependency, workflow
or live-system change. AWS comparison and measured AMD64 performance remain deferred.
