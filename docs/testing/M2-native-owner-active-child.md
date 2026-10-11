# M2 native identity owner: active-child cancellation and caller deadlines

Bounded component qualification under [Core #187](https://github.com/gonz0w/aervium-core/issues/187)
and the admitted [private-owner refinement](../milestones/M2-bootstrap-control-plane/live-identity-owner-v1.md).
Requirements: M2-ID-004 / M2-OPS-001/002. The broader
[Core #106](https://github.com/gonz0w/aervium-core/issues/106), held configuration/key
[Core #107](https://github.com/gonz0w/aervium-core/issues/107) and first-slice
[Core #105](https://github.com/gonz0w/aervium-core/issues/105) gates remain open.

## Observable boundary

Every query position, 0–17, runs separately for both actual non-root roles with
explicit caller cancellation and an earlier real caller deadline: 72 workers.
The private native owner captures actual credentials, opens/retains the fixed
five sources and runs installed `/usr/bin/getent` for each successful prefix.
Only the selected helper is a private synthetic sleeper in the same test binary.
Its inherited UID/GID triplets, normalized groups and untainted kernel capture
must match the fixed fixture role before publishing its private readiness PID.
It otherwise sleeps for ten seconds; normal exit cannot pass the SIGKILL assertion.

Cancellation waits for readiness and kernel PID liveness while the original
caller remains active. The deadline case uses `context.WithDeadline`, three
seconds after context creation, for the entire owner construction. Its selected
child context must expire with DeadlineExceeded at precisely that caller deadline
minus the existing 200-ms cleanup reserve. The original caller subsequently
expires with DeadlineExceeded, rather than being replaced by cancellation.
These correctness assertions do not measure performance or promise availability.

The fixture wraps only that synthetic command's Cancel callback. Before invoking
its ordinary Process.Kill, it independently checks the matching ready/live PID,
zero source releases and every acquired descriptor still open/CLOEXEC. The
callback does not delay termination, change credentials or release custody.
After admission returns, actual WaitStatus must show SIGKILL. Every installed
prefix child and selected synthetic child must be reaped; capture is empty with
no cap flag or interrupted pipe reader. No owner escapes, and the executor stops
at exactly `slot + 1` commands and `2 * slot + 1` owner guards.

The fixture also wraps the original private releaser with a counter. Release must
occur exactly once, after all command Wait states exist and the executor pending
channel is cleared. It invokes the original source Close. All source FDs then
return EBADF; the shared lifetime is Closed, its cancellation hook completes,
source state is terminal and no global shutdown-retention root is created.
Copied owners/sources reject revalidation/inventory. Repeated close is harmless;
owner begin and a fresh-context executor retry reject without another child,
partial observations or second release. The readiness watcher is joined and
its file/directory explicitly removed before the owner worker exits. The root
fixture parent confirms each worker's Wait/reap.

## Candidate and verification

The [candidate receipt](M2-native-owner-active-child-receipt-2026-10-11.json)
binds all 69 compiled Go source/tool pin inputs, independent byte-identical
FreeBSD/amd64 CGO-disabled coverage builds, transfer digest, fresh patched
FreeBSD 15.1-RELEASE-p4 kernel/runtime/package identity and official
[FreeBSD errata](https://www.freebsd.org/releases/15.1R/errata/) index observation.
Dated source/license/advisory dispositions are reused only after fresh installed
hash and selected package-manifest agreement. No independent source-to-installed
binary reproducibility or fresh advisory-text review is claimed.

The new matrix has 75 named passes across 72 non-root workers; selected owner
regressions add 17 named passes across 16 workers: 92 names and 88 worker reaps.
The matrix confirms 612 installed prefix helper reaps and 72 synthetic sleeper
kills/reaps; regressions add 144 installed reaps and two initially uncertain
synthetic children later drained. The earlier regression fixture's manual source
close after drain remains a historical limitation. This new matrix qualifies
confirmed cleanup only and adds no unconfirmed-child retention claim.

Run only the new native matrix and those owner regressions on this changed
candidate; do not rerun successful unchanged historical native matrices.
Relevant host race tests cover custody/localidentity scheduling and comparison,
with their standalone synthetic child skipped. Required Go analysis, final
foundation/lint/68 tooling regressions and redacted secret checks bind this
candidate separately. Required PR checks still select the existing full custody
risk lane; PR/issue records link the exact signed-head CI result.

All guest jobs must succeed. Teardown verifies byte-for-byte registry restoration,
worker/synthetic child/getent/PostgreSQL absence, readiness path and fixture/binary/
package-cache removal, QEMU reap, loopback listener closure, ephemeral SSH-key
removal and unchanged baseline checksum. Failed/skipped/historical receipts remain
authoritative for their respective candidates. Direct worker/sleeper exits do
not aggregate coverage; this is no native owner coverage or native race claim.

## Remaining scope

The commands are synthetic fault fixtures, not observed installed getent
misbehavior or exhaustive process-failure coverage. Delayed/unconfirmed Start,
kill/read/deadline cleanup, cancellation/close versus successful completion,
overlapping operations, later credentials, real set-ID executable admission,
exact cap success boundaries, independent ACL/FS/ancestor-edge and source-constructor
faults remain separate. No held config/key/target/lock/database/runtime authority,
public API, format, dependency, workflow or live-system change is introduced.
AWS comparison and measured AMD64 performance remain deferred.
