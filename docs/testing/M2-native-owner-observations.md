# M2 native owner zero-exit observation faults

Tracks [Core #181](https://github.com/gonz0w/aervium-core/issues/181), a bounded
slice of [identity acceptance #106](https://github.com/gonz0w/aervium-core/issues/106).
The [approved refinement](../milestones/M2-bootstrap-control-plane/live-identity-owner-v1.md)
and [identity contract](../milestones/M2-bootstrap-control-plane/local-identity-contract-v1.md)
require M2-ID-003 successful stale/truncated observation rejection and
M2-ID-004 / M2-OPS-001/002 terminal cleanup. Production is unchanged.

The marker-guarded disposable root parent launches 72 separate actual non-root
workers: two faults at all eighteen slots for each fixed role. The composed owner
captures real kernel credentials, retains the fixed source chains, derives its
installed plan and executes all preceding queries through `/usr/bin/getent`.
At the selected slot only, its private test command seam substitutes the current
test executable as a zero-exit wrapper. No source or installed binary is edited.

The wrapper confirms exact inherited kernel triplets/groups/no taint, opens the
fixed sources for a detached comparison plan, verifies its arguments are exactly
the selected query and closes every acquired descriptor (EBADF). This test-only
plan is an output oracle, never startup/action authority. It executes the actual
installed getent query with fixed working directory/environment, bounded output
and confirmed successful empty-stderr exit/reap. The unmodified bytes must pass
`CheckObservation` before the wrapper can generate the fault.

| Fault | Confirmed synthetic output |
| --- | --- |
| Stale | Replace exactly one protected account UID or group GID with fixture sentinel 41999; preserve output size and all other fields/rows |
| Truncated | Emit only the first byte of the confirmed complete installed output |

Both mutated outputs must fail the pure comparison before emission. The wrapper
writes only those bytes and exits zero, bypassing test-summary/coverage output.
The owner worker separately checks every executor child's successful process
state: a wrapper failure cannot masquerade as a successful bad observation.
The stale enumeration case changes writer UID 41001 or private GID 41201;
keyed cases change the returned row's corresponding numeric ID. This is one
bounded fault of each kind per slot, not exhaustive grammar/fault coverage.

Rejection must stop at exactly `slot + 1` executor children and
`2 * (slot + 1)` owner guards. No later child, partial owner, observation or
result is delivered. The executor stays unusable with no pending child; every
owner source FD is EBADF, lifetime and cancellation-hook cleanup completes and
no shutdown root remains. Copied terminal owners/sources reject revalidation,
inventory and retry; a retry returns zero bytes in all eighteen observation
slots and starts no child. Ordinary caller context remains active through rejection.

The matrix confirms 612 preceding direct getent children, 72 nested installed
lookups and 72 zero-exit wrappers reaped. Together the two faults/roles cover
684 installed lookups (`4 * sum(1..18)`). Its 75 named passes and 72 owner workers
combine with 17 owner-regression passes and sixteen workers: 92 named passes,
88 owner workers, 828 installed helper reaps and two synthetic initially uncertain
children fixture-drained. Wrapper sources also close before their nested lookup.
The existing 64-FD limit applies. Host race checks pass 380 named tests with the
standalone helper-child skip; host/FreeBSD analysis and final foundation/lint/
68 regressions/redacted secret checks pass.

The [candidate receipt](M2-native-owner-observations-receipt-2026-10-11.json) binds
66 source/pin files, actual Go 1.27.2 metadata, byte-identical independent rebuild/
transfer and fresh patched FreeBSD 15.1-RELEASE-p4 installed runtime/manifests.
Original registries restore byte-exactly; helper/runtime/package hashes stay
unchanged. All workers/helpers/wrappers, private directories, binary, cache and
temporary helper fixtures are cleaned. QEMU stops/reaps, its loopback listener
closes, ephemeral keys are deleted and baseline checksum stays unchanged. Current
primary errata IDs match the prior 31 reviewed IDs; dated source/license/advisory
dispositions are reused only after fresh installed bytes/manifests match. Earlier
failed/skipped evidence and source/package correspondence limits remain historical.
No source-to-installed-binary reproducibility claim follows.

Bad stdout is supplied by a private synthetic wrapper, not by a misbehaving
installed getent. This qualifies owner rejection composed with actual native
capture/source custody and confirmed installed baseline/prefix lookups. Direct
worker/wrapper exits do not aggregate coverage: no native coverage, race,
performance or availability claim. Earlier matrices keep their exact receipts
instead of being rerun on unchanged inputs. Real set-ID owner admission, later
credential changes, complete helper execution/pipe/cap faults, active-child/
deadline/concurrent completion and independent ACL/FS/ancestor-edge/construction
faults remain under #106. #107 stays blocked by full #106; #105 and held config/
key/target/lock/schema/database/runtime/release gates remain open. AWS comparison
and measured AMD64 performance remain deferred. No API, format, dependency,
workflow, installer or live-system change. Rollback removes these tests and dated
evidence; historical receipts remain unchanged.
