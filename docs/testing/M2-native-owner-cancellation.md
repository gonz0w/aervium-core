# M2 native identity-owner cancellation barriers

Tracks [Core #169](https://github.com/gonz0w/aervium-core/issues/169), a bounded
slice of [identity acceptance #106](https://github.com/gonz0w/aervium-core/issues/106).
The [approved owner refinement](../milestones/M2-bootstrap-control-plane/live-identity-owner-v1.md)
requires fail-closed cancellation under M2-ID-004 / M2-OPS-001/002. This change
adds tests to the [isolated native composition](M2-private-native-identity-owner.md);
it changes no production behavior or public/operator authority.

The disposable installed-account fixture runs 45 separate non-root processes
per role, writer and migrator. Each process uses actual kernel credentials,
fixed retained registry/helper paths and the installed `/usr/bin/getent`.

| Cancellation point | Expected helpers before rejection |
| --- | --- |
| Before source acquisition, after source acquisition, before observation | 0 |
| Guards 1–36: before/after each of 18 installed observations | `floor(guard / 2)` |
| Guard 37: executor's complete-sequence barrier | 18 |
| Guard 38: owner's additional source/kernel barrier | 18 |
| Guard 39: copied owner's retained revalidation | 18, with no new inventory |
| Idle cancellation after admission, without a method triggering cleanup | 18 |
| Already-expired caller input | 0, with no owner state acquired |

Two further positive cases call the fixed writer/migrator constructors directly,
with nil fixture hooks. They revalidate without helper inventory, close through
copies, confirm descriptor release and reject subsequent use. All other selected
workers use private hooks only to cancel/count barriers and track the actual
fixed helper command. No supplied observation, credential or source establishes
admission. The isolated stage still uses detached parsed configuration.

Each cancellation checks the exact preceding child count and guard, fixed
rejection, no partial owner/result, confirmed helper reaps, nil pending child,
all acquired source descriptors returning EBADF, terminal source state and
completed cleanup/caller hook. Repeated/copied close stays successful; terminal
revalidation/begin cannot retry or launch another child. Ordinary confirmed
cleanup must not create a shutdown root. The existing unconfirmed-child cases
retain their distinct sticky shutdown classification.

The [candidate receipt](M2-native-owner-cancellation-receipt-2026-10-11.json)
binds exact source/pin hashes, a byte-identical rebuild and transfer, named native
tests, fresh installed runtime/package provenance and verified teardown. All
93 new matrix named checks (90 workers plus role/parent checks) and 17 existing
owner checks pass on patched FreeBSD 15.1-RELEASE-p4. The matrix tracks and confirms
792 actual getent reaps; the two fixed-constructor workers use a further 36
installed observations without command hooks. Existing regressions confirm 144
actual getent reaps and fixture-drain two synthetic uncertain children. Host race
checks pass 380 named tests, with the standalone helper-child skip retained.
Source analysis and foundation/lint/68 regressions/redacted secret checks pass.
The first VM attempt failed SSH transport before package-update output; no owner
test ran and guest restoration is not claimed for that attempt. Its VM/key/listener
cleanup and unchanged baseline are verified and retained alongside the passing
fresh retry. The passing retry restores registries byte-for-byte, removes fixtures
and package cache, stops/reaps QEMU, removes its key, closes the loopback listener
and verifies the original baseline checksum. Earlier source/package correspondence
limits remain explicit; no source-to-installed-binary reproducibility is claimed.
The parent runs with the existing 64-FD limit. Directly exiting fixture children
do not aggregate coverage; no native coverage or race claim follows. Host race
checks exercise the existing scheduler/executor; this FreeBSD-only matrix is
qualified by native execution.

This deterministic matrix cancels at boundaries after confirmed helper cleanup;
it does not establish active-child cancellation, earlier live deadline expiry,
cancel/close versus concurrent completion, overlap or the full native concurrency
matrix. Complete source/helper/ancestor/content/owner/mode/ACL/FS/edge substitutions
and credential faults remain under #106. Held configuration/key #107 stays blocked
by complete #106 acceptance. Target/lock/database/runtime and first-slice #105
remain open. AWS comparison and measured AMD64 performance remain deferred.

No dependency, workflow, persistent format, account installer or live-system change
is introduced. Guest fixture registry changes are restored before VM teardown.
Rollback removes only tests and dated evidence, with no data migration.
