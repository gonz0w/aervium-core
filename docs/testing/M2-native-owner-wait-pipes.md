# M2 native identity-owner Wait and inherited-pipe uncertainty

Scope: [Core #185](https://github.com/gonz0w/aervium-core/issues/185), a bounded
part of [#106](https://github.com/gonz0w/aervium-core/issues/106). The
[approved refinement](../milestones/M2-bootstrap-control-plane/live-identity-owner-v1.md)
requires M2-ID-004 / M2-OPS-001/002 sticky shutdown when child/reader ownership
cannot be confirmed. The [candidate receipt](M2-native-owner-wait-pipes-receipt-2026-10-11.json)
binds exact compiled sources and pins; signed-head required CI is separate GitHub
evidence. This test-only matrix supplies no startup or action authority.

## Matrix and classification

Both actual non-root roles run each of three faults at all eighteen query slots:
108 isolated owner workers. Every preceding query uses installed getent, with
actual kernel capture and fixed retained source guards. Only the selected private
fixture command is substituted. SIGCHLD changes occur only in its isolated worker.

| Fault | Independently asserted cause |
| --- | --- |
| Missing Wait state | Ignore SIGCHLD only before the selected synthetic child starts; Process exists but ProcessState is nil, without a cap/read interruption. Reset the signal and independently confirm kernel PID absence. This is not a confirmed Go Wait/reap. |
| Zero-exit inherited pipes | Reap a successful synthetic parent, confirm reader interruption and that its pipe-holder descendant is still alive before fixture kill. |
| Nonzero-exit inherited pipes | Reap a parent with exit 17 and confirm reader interruption; the exit error must not hide pipe ownership uncertainty. |

The private pipe holder inherits the parent's output streams. The executor's
existing WaitDelay closes interrupted readers; it cannot establish descendant
ownership or repair uncertainty. The disposable fixture alone kills its known
synthetic descendant and requires ESRCH from signal-zero probes. Raw output,
diagnostics and PID values are absent from committed evidence.

Every case requires exactly `slot + 1` command attempts and `2 * slot + 1` owner
guards. No after-child guard or later lookup occurs after the fault. The owner
returns nil with the fixed shutdown-required error while its caller context is
still active. Copies and repeated closes preserve that error. Executor retry
starts no child or guard and returns zero bytes in every slot.

## Retention and process-exit cleanup

The lifetime cleanup and cancellation hook finish, but a counted source-releaser
wrapper must never run. Every acquired FD remains open with CLOEXEC and its
original stat identity; source state stays held and the executor is unusable
with pending nil. Independent helper/descendant absence after fixture cleanup
cannot turn this outcome into ordinary rejection or successful close.

The attempt helper then returns only integer FD/stat values and a release
counter. Owner/source/lifetime/os.File pointers leave the worker's live stack.
Two forced GCs must preserve all held FDs and the single strong lifetime root.
A subsequently recovered rooted lifetime still reports shutdown; both fixed
constructors reject. Release count stays zero. This tests retention of an
unpublished owner after its ordinary local references are discarded.

The new matrix never manually closes sources or resets shutdown retention.
Each worker exits directly; the root fixture parent confirms worker Wait/reap.
Kernel process exit owns retained FD cleanup. The sixteen-worker historical
owner regression still contains its older fixture-only manual close after
blocked-child drain; that evidence is preserved and does not substitute for
the new process-exit retention checks. Full runtime readiness/drain/lock ownership
is outside this private component.

## Candidate verification and recovery

Run only this new matrix plus the existing owner regressions under 64 FDs:
128 named passes, comprising 111 matrix names and 17 regressions, with 124 owner
workers total. The matrix confirms 918 installed prefix lookups and 72 synthetic
parent reaps, 36 missing-Wait helper PID absences and 72 pipe-holder descendant
absences after fixture kill. Regressions add 144 installed reaps and drain two
initially uncertain synthetic children. Unchanged historical matrices are not
rerun. Direct worker/child exits do not aggregate native coverage.

The receipt binds 68 source/pin digests, actual Go 1.27.2, CGO-disabled FreeBSD
AMD64 v1 coverage metadata, independent byte-identical rebuild and transfer.
Fresh selected installed files/manifests, kernel/header/runtime and package
inventory match the previously reviewed runtime after patch/reboot verification
of FreeBSD 15.1-RELEASE-p4 kernel, running kernel and userland. Dated source,
license and advisory dispositions are reused only after that match. Fresh
[official errata](https://www.freebsd.org/releases/15.1R/errata/) web/HTML content,
raw index digest and 31 advisory IDs match the prior review; no fresh advisory
text/disposition or source-to-installed-binary reproducibility is claimed.

Focused host race passes 380 named tests with the standalone helper child skipped.
Host/FreeBSD Go analysis and final foundation/lint/68 regressions/redacted secrets
pass. Shared custody selects the existing required full CI lane; no new workflow,
paid runner, dependency or runtime behavior is added.

Private PID files/directories are removed. Registries restore byte-for-byte;
worker/helper/descendant/getent/PostgreSQL processes, fixture paths, binary and
package cache are absent before VM shutdown. QEMU is stopped/reaped, its loopback
listener closed, ephemeral keys removed and original baseline checksum unchanged.
QEMU timings prove correctness, not native race, performance or availability.

## Remaining acceptance

Private synthetic Wait/pipe faults do not establish installed getent misbehavior
or exhaustive process uncertainty. Arbitrary read faults, unconfirmed Start/kill,
active-child/caller-deadline/concurrent completion, exact cap success boundaries,
real set-ID/later credential changes and independent ACL/FS/ancestor-edge/internal
construction cases remain separate. Complete #106 stays open and blocks held
config/key #107; target/lock/database/runtime, first-slice #105 and release gates
remain open. AWS comparison and measured AMD64 performance stay deferred.
