# M2 native identity-owner source metadata changes

Tracks [Core #173](https://github.com/gonz0w/aervium-core/issues/173), a bounded
slice of [identity acceptance #106](https://github.com/gonz0w/aervium-core/issues/106).
The [approved owner refinement](../milestones/M2-bootstrap-control-plane/live-identity-owner-v1.md)
requires source/metadata rejection under M2-ID-004 / M2-OPS-001/002.
This test/evidence change adds no production behavior or hook.

The root parent changes metadata only in the marker-guarded disposable VM.
Separate actual non-root writer and migrator workers perform kernel capture,
fixed source admission and installed helper queries. Each of the five paths
(`/etc/passwd`, `/etc/group`, `/etc/nsswitch.conf`, `/etc/pwd.db`, `/usr/bin/getent`)
is tested with each fault at forty barriers per role: after source acquisition,
all 38 admission guards and retained guard 39. The 1,200-case matrix covers:

| Fault | Observable mutation |
| --- | --- |
| UID owner | Root UID replaced with fixture PostgreSQL UID 41003 |
| GID owner | Root GID replaced with operator GID 41301 |
| Permission mode | Group-write bit 0020 added to the original mode |

Each mutation keeps the original regular inode and byte sequence. The parent
checks the exact changed UID/GID/mode and unchanged bytes/inode before allowing
the worker to resume. No source data travels through the fixed one-byte fixture
handshakes. The public database is inspected by the root fixture; production
still retains only its metadata and never reads or hashes it. The mutation test never
reads the privileged password sources.

The shared source-fault worker is extracted from the previously qualified
[edge matrix](M2-native-owner-source-edges.md). It proves every preceding helper
has reaped, with exactly `min(18, guard / 2)` children, before the mutation.
The owner must reject, return no partial/result authority and start no later
helper. Every acquired source FD must return EBADF, the lifetime must be closed,
the cancellation hook complete and no child or shutdown root remain. Only then
may the parent restore root ownership and the original mode on the same inode.
It checks the original bytes too. Every terminal/copied owner and source rejects
revalidation, inventory and retry afterward. Cleanup registration also restores
a partially failed mutation after the parent has killed/reaped a failed worker.

Metadata syscalls also change ctime and can update ACL mode entries. These cases
qualify actual in-place UID/GID/mode faults; they do not independently isolate
every detection predicate. Independent content, ACL, filesystem and ancestor
faults, internal source-constructor races, full credential/helper failures and
native concurrency/deadline/completion qualification remain under #106.

The [candidate receipt](M2-native-owner-source-metadata-receipt-2026-10-11.json)
binds all 62 source/pin files, actual Go 1.27.2 metadata, byte-identical independent
native rebuild/transfer and fresh patched FreeBSD 15.1-RELEASE-p4 runtime/package
provenance. There are 1,203 new matrix named passes (1,200 workers), 403 edge
regression passes (400 workers) and 17 existing owner passes (16 workers):
1,623 named passes and 1,616 reaped workers overall. The metadata matrix confirms
11,340 installed getent reaps; regressions confirm 3,924 actual getent reaps and
fixture-drain two synthetic uncertain children. The existing 64-FD limit applies.
Relevant host race checks pass 380 named tests with the standalone child skip
preserved. Required host/FreeBSD analysis and foundation/lint/68 regressions/
redacted secret checks pass. The first vulnerability lookup failed under sandbox
DNS; the network-enabled retry passed, and the receipt retains that failure.

All source bytes, inodes, ownership and modes are restored per metadata case;
external registry restoration is byte-exact, original helper/runtime hashes
remain unchanged and edge backups/replacements are absent. Workers, descriptors,
private directories and package cache are cleaned. QEMU stops and reaps, its
loopback listener closes, ephemeral keys are deleted and the baseline checksum
is unchanged. Current primary errata IDs match the prior 31 reviewed IDs; dated
source/license/advisory dispositions are reused only after fresh installed bytes
and manifests match. Historical source/package correspondence limits remain;
there is no source-to-installed-binary reproducibility claim.

Direct worker exits do not aggregate coverage; host checks and cross-builds do
not qualify this native matrix. No native race, performance or availability claim
follows. [Core #107](https://github.com/gonz0w/aervium-core/issues/107) stays blocked
by full #106 acceptance, and first-slice #105/target/lock/database/runtime gates
remain open. AWS comparison and measured AMD64 performance remain deferred.
No dependency, workflow, API, format, installer or live-system change. Rollback
removes tests and dated evidence; historical receipts remain unchanged.
