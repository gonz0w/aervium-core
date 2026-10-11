# M2 native identity-owner source content changes

Tracks [Core #175](https://github.com/gonz0w/aervium-core/issues/175), a bounded
slice of [identity acceptance #106](https://github.com/gonz0w/aervium-core/issues/106).
The [approved owner refinement](../milestones/M2-bootstrap-control-plane/live-identity-owner-v1.md)
requires source-change rejection under M2-ID-004 / M2-OPS-001/002, with actual
M2-ID-003 role admission. This change adds tests and evidence only.

The root parent changes the final byte of each fixed public source with XOR 1
in the marker-guarded disposable VM. Separate actual non-root writer and
migrator workers perform kernel capture, fixed source admission and installed
helper queries. Each of `/etc/passwd`, `/etc/group`, `/etc/nsswitch.conf`,
`/etc/pwd.db` and `/usr/bin/getent` is tested at forty barriers per role: after
source acquisition, all 38 admission guards and retained guard 39. This is
400 credential-isolated workers. No source contents travel through the fixed
one-byte fixture handshakes.

The parent verifies the same inode, size, UID/GID and full mode, unchanged prefix
bytes and exactly the intended final-byte change. Each write confirms sync and
close; no writable helper descriptor is held across execution. The public
database is inspected by the root synthetic fixture; production retains only
its metadata and never reads or hashes it. The mutation tests never open
privileged password sources.

The unchanged shared source-fault worker from the
[edge matrix](M2-native-owner-source-edges.md) confirms exactly
`min(18, guard / 2)` preceding installed helper children have reaped before
allowing a mutation. The owner must reject, return no partial/result authority
and start no later helper. Every acquired source FD must return EBADF, the
lifetime must be closed, the cancellation hook complete and no child or
shutdown root remain. Only then may the parent restore the original byte;
it verifies all bytes and original inode/size/ownership/mode. Every terminal
copied owner and source rejects revalidation, inventory and retry afterward.
Registered cleanup also restores a partially failed write after the parent
kills/reaps a failed worker. The outer fixture retains an installed-helper
backup for failure recovery and confirms helper bytes before teardown.

Writes also change mtime/ctime. These cases qualify an actual in-place content
fault, without independently isolating a hash predicate or proving exhaustive
byte, parser or predicate coverage. Independent ACL/filesystem and ancestor
faults, internal source-constructor races, full credential/helper failures and
native active-child/deadline/concurrent completion qualification remain under
#106. The [metadata](M2-native-owner-source-metadata.md) and edge receipts keep
their exact historical candidates; those matrices are not rerun here because
their shared worker and production inputs are unchanged.

The [candidate receipt](M2-native-owner-source-content-receipt-2026-10-11.json)
binds all 63 source/pin files, actual Go 1.27.2 metadata, a byte-identical
independent native rebuild/transfer and fresh patched FreeBSD 15.1-RELEASE-p4
runtime/package provenance. There are 403 new named passes (400 workers) and
17 existing owner passes (16 workers): 420 named passes and 416 reaped workers
overall. The new matrix confirms 3,780 installed getent reaps; owner regressions
confirm another 144 actual getent reaps and fixture-drain two synthetic uncertain
children. The existing 64-FD limit applies. Relevant host race checks pass
380 named tests with the standalone child skip preserved. Required host/FreeBSD
analysis and foundation/lint/68 regressions/redacted secret checks pass.

Source bytes and original inode/size/ownership/mode are restored per content
case. External registry restoration is byte-exact, original helper/runtime
hashes remain unchanged and no edge backup/replacement is left. Workers,
descriptors, private directories and package cache are cleaned. QEMU stops and
reaps, its loopback listener closes, ephemeral keys are deleted and the baseline
checksum is unchanged. Current primary errata IDs match the prior 31 reviewed
IDs; dated source/license/advisory dispositions are reused only after fresh
installed bytes and manifests match. Historical failures/skips and source/package
correspondence limits remain in their receipts. There is no new
source-to-installed-binary reproducibility claim.

Direct worker exits do not aggregate coverage; host checks and cross-builds do
not qualify this native matrix. No native race, performance or availability
claim follows. [Core #107](https://github.com/gonz0w/aervium-core/issues/107)
stays blocked by full #106 acceptance, and first-slice #105/target/lock/database/
runtime gates remain open. AWS comparison and measured AMD64 performance remain
deferred. No dependency, workflow, API, format, installer or live-system change.
Rollback removes this test and dated evidence; historical receipts stay unchanged.
