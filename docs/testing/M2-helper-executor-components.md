# M2 isolated bounded helper executor

Tracks [Core #98](https://github.com/gonz0w/aervium-core/issues/98) under the
[admitted local identity v1 contract](../milestones/M2-bootstrap-control-plane/local-identity-contract-v1.md).
The private `internal/keycustody` engine obtains the two enumerations,
six UID/name queries and ten GID/name queries from the immutable validated `localidentity` plan.
No command, role, account name, path or timeout option is exposed. Its fixed
command constructor selects `/usr/bin/getent`, working directory `/`, nil stdin,
exactly `LC_ALL=C`, no extra descriptors and no credential override.

Execution remains private and disconnected from all product entrypoints. The
engine requires a private revalidation callback before/after each child and once
after the complete sequence, but a callback is not proof of source custody or
actual kernel identity. That native composition and installed helper/libc/loader
qualification must be completed before invoking the fixed helper in a product.
Tests substitute only the current synthetic test binary through private seams;
they neither read installed account/NSS files nor run installed getent.

One five-second budget covers the entire sequence. An earlier caller deadline
reduces it. Up to 200 ms (at most one quarter of the remaining budget) is reserved
inside that same deadline for cancellation, kill, wait and pipe cleanup. No
per-child deadline renews the budget. Each stdout stores at most 1 MiB; stderr
stores at most 4 KiB. The first excess write cancels the child immediately.
Only confirmed zero-exit, empty-stderr output is parsed, and the complete row
comparison for that slot must pass before another child starts. Errors return
no partial observations or raw diagnostics. The portable supplied-observation
API shares the exact same row comparator; its behavior and fuzz oracle stay
unchanged.

The executor permits one sequence/child at a time; concurrent invocation rejects
immediately. Any failed sequence permanently invalidates that executor. A blocked
start/cancel/wait/reader that does not finish by the original cleanup deadline
returns the distinct fixed **process shutdown required** error, with no reusable
engine. An inherited pipe remaining open after child exit also requires shutdown:
closing its readers does not prove the pipe owner is gone. Tests explicitly remove
their synthetic pipe owner and release their blocked cancellation fixture.
Missing process state after `Wait` also mandates shutdown. The stream adapters
track reader errors separately because Go preserves an earlier exit error over
`ErrWaitDelay`; a nonzero exit must not hide forced pipe cleanup.
This component reports the mandatory shutdown condition; it does not yet supply
a service supervisor, terminate the application or grant operation authority.

| Test | Requirement / evidence |
| --- | --- |
| `TestHelperCommandProfile` / `TestHelperSequence` | Exact fixed path/environment/cwd/stdin/FD/credential profile, all 18 canonical arguments in order, 37 guard barriers, complete comparisons and confirmed child exits |
| `TestHelperFailureStopsSequence` | Nonzero/signal, empty/nonempty/exact/over-limit stderr, over-limit stdout, zero-exit missing/truncated/stale rows; each of the 18 failing slots stops subsequent execution and invalidates reuse |
| `TestHelperGuardBarriers` | Rejection at every before/after/final barrier, no further child, redacted error and no partial result |
| `TestHelperBounds` | Exact stdout/stderr caps and cap-plus-one cancellation; exact 1 MiB confirmed child capture |
| `TestHelperCancellationAndSharedBudget` | Caller cancellation, earlier deadline and cumulative sequence exhaustion with confirmed kill/reap/reader completion inside the shared budget |
| `TestHelperInvalidAndSpawnFailure` | Nil/zero objects/callbacks, canceled/expired context, invalid test budget, absent child and spawn failure; no result/retry |
| `TestHelperUnconfirmedCleanup` | Deterministically blocked test cancellation crosses the cleanup deadline, mandates shutdown and cannot reuse the engine; fixture then confirms cleanup |
| `TestHelperConcurrentSequence` | A second invocation cannot start while the first owns the engine |
| `TestHelperInheritedPipeShutdown` | Zero/nonzero child exits with a forked test pipe owner require shutdown after bounded reader cleanup, including cleanup errors masked by exit failure; fixture separately removes its pipe owner |
| `TestHelperFailedWaitShutdown` | Isolated child controller ignores SIGCHLD so the kernel automatically reaps its helper; actual `Wait` error/no exit state mandates shutdown and prohibits reuse |
| `TestNativeHelperRoles` / `TestNativeHelperRoleChild` | Actual numeric non-root writer/migrator credentials before every synthetic child and after the sequence; native root policy rejects before spawning |

The [native receipt](M2-helper-executor-native-receipt-2026-10-10.json) binds
source/binary/inventory, patched FreeBSD provenance, successful and failed
attempts and teardown. Host race tests cover the parent executor and concurrent
bounded stream writers. The serial synthetic child bypasses the race runtime's
one-second atexit delay so it can exercise the actual fixed dependency budget;
no synthetic-child or native race-instrumentation claim is made. Focused work
precedes one complete security-sensitive Go checkpoint plus foundation checks.
The original checkpoint had thirteen Core fuzz targets; the current inventory
has fourteen. This relocation changes none.

The first native suite attempt, concurrent with host fuzzing, failed intermittent
execution/deadline/cleanup assertions. The unchanged binary passed the complete
serial suite and ten additional sequences under FD limit 64 (180 confirmed child
exits). Both attempts are retained; scheduling contention is suspected but not
established, and no deployment availability under load is qualified. The VM,
children, fixtures, package cache and ephemeral SSH authority were removed and
the original image checksum verified after teardown.

## Custody-side relocation

[Core #161](https://github.com/gonz0w/aervium-core/issues/161) relocates the private
engine and native/installed tests under the approved lifetime-owner refinement.
[New candidate evidence](M2-custody-helper-relocation.md) is separate from the
original receipt. The historical inherited-pipe test named zero and nonzero exits
but selected the zero-exit fixture for both; those historical passes do not prove
the nonzero masking assertion. The relocated test selects each intended fixture
and explicitly verifies zero success versus exit 17 before checking no reuse.
The executor's production cleanup classification is unchanged.

## Remaining admission

This is process-mechanics evidence for subsets of M2-ID-003/004 and M2-OPS-001/002.
It does not qualify installed libc observations or a live identity handle.
The [installed helper checkpoint](M2-installed-helper-qualification.md) separately
records executable/libc/libsys/loader hashes, vendor package/build/license/advisory
evidence and actual installed registry/libc comparisons in the disposable VM.
Live kernel/source custody must be composed around execution and retained through target checks, ownership
locks, DB connections and subsequent operations. Multiple independent engines
are not an admitted product concurrency model; the eventual custody owner must
own the sole executor and honor every terminal failure/shutdown outcome.

Complete M2-CONFIG-002/OWN-001, target/storage binding, locks, schema/payloads and
durable startup remain open. No account installer, listener, database call,
identity change or exported helper invocation is delivered. Existing native
key/config/kernel/source receipts keep their exact historical source bindings.
AWS reference and measured AMD64 performance remain deferred.
