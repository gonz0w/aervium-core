# M2 native identity-owner helper execution failures

Scope: [Core #183](https://github.com/gonz0w/aervium-core/issues/183), a bounded
part of [#106](https://github.com/gonz0w/aervium-core/issues/106). The
[approved owner refinement](../milestones/M2-bootstrap-control-plane/live-identity-owner-v1.md)
requires M2-ID-004 / M2-OPS-001/002 execution rejection and confirmed cleanup.
The [candidate receipt](M2-native-owner-execution-receipt-2026-10-11.json)
binds exact compiled sources and pins; required signed-head PR checks remain
separate GitHub evidence. This test/evidence change adds no product authority.

## Matrix and observable rejection

Both actual non-root roles run each of six faults at every one of eighteen query
positions: 216 isolated owner workers. The root fixture parent installs only the
existing synthetic accounts in a disposable FreeBSD snapshot, drops complete
credentials for each worker, bounds output/deadline and confirms worker reaping.
The owner uses actual kernel capture and its fixed retained source chains.
Every earlier query executes the unchanged installed `/usr/bin/getent` and must
exit successfully and pass the immutable comparison before reaching the fault.
Only the selected private test command factory substitutes the fault attempt.

| Fault | Independently asserted cause |
| --- | --- |
| Failed start | Fixed nonexistent absolute executable; no Process/ProcessState, no output and no synthetic child |
| Nonzero exit | Reaped synthetic process has exit code 17 |
| Signal | Native WaitStatus records SIGKILL, rather than a substituted exit code |
| Stderr | Successful child emits nonempty diagnostic bytes without a cap violation |
| Stderr cap | 4097 synthetic bytes trigger the stderr exceeded flag; retained storage stays at most 4096 bytes |
| Stdout cap | 1048577 synthetic bytes trigger the stdout exceeded flag; retained storage stays at most 1 MiB |

No raw observations or diagnostics enter the receipt. The cap tests assert which
stream exceeded its limit after confirmed Wait and assert neither reader recorded
an interrupted read. They qualify ordinary confirmed cleanup; neither a kill
request nor cap cancellation alone constitutes proof of cleanup.

Every case requires exactly `slot + 1` command attempts and `2 * slot + 1` native
owner guards. Execution rejection happens before the fault slot's after-child
guard, unlike the successful bad-output matrix. All started children are reaped;
36 failed-start attempts have no child. No later lookup or owner is delivered.
The caller context stays active, so a caller deadline cannot explain rejection.

Every acquired source FD is EBADF, source release has no cached error, lifetime
and cancellation-hook cleanup are complete, executor pending is nil and the
executor remains unusable. Repeated close succeeds without another release.
Copied owner/source handles reject revalidation, inventory and lifetime retry.
Executor retry starts no child/guard and returns zero bytes in all eighteen slots.
No sticky shutdown root survives these confirmed ordinary failures.

## Candidate verification and recovery

The native fixture runs only this new matrix and the existing sixteen-worker
owner regression suite under a 64-FD limit: 236 named passes, comprising 219
matrix names and 17 regressions; 232 owner workers total. The new matrix confirms
1836 installed prefix lookups and 180 synthetic process reaps. Regressions add
144 installed lookup reaps and fixture-drain two initially uncertain synthetic
children. The unchanged historical fault matrices are not rerun.

The receipt verifies 67 source/pin digests, Go 1.27.2, CGO-disabled FreeBSD AMD64 v1
coverage build metadata, an independent byte-identical rebuild and transfer.
Fresh package/base updates are followed by a reboot to FreeBSD 15.1-RELEASE-p4
kernel, running kernel and userland. Fresh selected getent/libc/libsys/loader
metadata, bytes, package manifests, kernel/header/runtime and package inventory
match the previously reviewed installed runtime. Dated source/license/advisory
dispositions are reused only after that match. An initial web fetch failed;
a successful fresh official HTML fetch verifies its digest and the same 31
advisory IDs. This does not refresh advisory-text dispositions or establish
source-to-installed-binary reproducibility.

Focused host race verification passes 380 named tests with the standalone helper
child intentionally skipped. Host/FreeBSD Go analysis and final foundation,
lint, 68 foundation regressions and redacted secret checks pass. Shared custody
continues to select the required full CI lane; successful unchanged historical
native matrices and full extended checkpoints are not repeated locally.

Original synthetic fixture registries are restored byte-for-byte. Worker/getent/
PostgreSQL processes, private fixture paths, test binary and package cache are
absent before VM shutdown. QEMU is stopped/reaped, its loopback listener closed,
ephemeral keys removed and the original baseline checksum unchanged. Direct
worker/child exits do not aggregate coverage; QEMU timings prove correctness,
not native race, measured performance or availability.

## Remaining acceptance

Fault commands are synthetic private test seams, not installed getent misbehavior
or exhaustive process-failure qualification. Exact cap success boundaries,
uncertain spawn/read/wait/inherited pipes, active-child/caller-deadline/concurrent
completion, real set-ID owner admission and later credential changes remain
separate. Independent ACL/FS/ancestor-edge/construction and complete #106
acceptance stay open. Held config/key #107 remains blocked by #106; target, lock,
database, runtime, first-slice #105 and release gates remain open. AWS comparison
and measured AMD64 performance remain explicitly deferred.
