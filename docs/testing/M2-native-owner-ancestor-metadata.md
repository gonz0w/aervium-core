# M2 native identity-owner ancestor metadata changes

Tracks [Core #177](https://github.com/gonz0w/aervium-core/issues/177), a bounded
slice of [identity acceptance #106](https://github.com/gonz0w/aervium-core/issues/106).
The [approved owner refinement](../milestones/M2-bootstrap-control-plane/live-identity-owner-v1.md)
requires retained ancestor-change rejection under M2-ID-004 / M2-OPS-001/002,
with actual M2-ID-003 role admission. This change adds tests and evidence only;
production and the qualified shared source-fault worker stay unchanged.

The marker-guarded disposable root parent independently changes the UID owner,
GID owner or group-write permission of each distinct held ancestor: `/`, `/etc`,
`/usr` and `/usr/bin`. Separate actual non-root writer and migrator workers
perform kernel capture, fixed source admission and installed helper queries.
Each ancestor/fault is tested at forty barriers per role: after acquisition,
all 38 admission guards and retained guard 39. This is 960 isolated workers.

| Fault | Observable mutation |
| --- | --- |
| UID owner | Root UID replaced with fixture PostgreSQL UID 41003 |
| GID owner | Root GID replaced with operator GID 41301 |
| Permission mode | Group-write bit 0020 added to the original directory mode |

Every mutation preserves the ancestor inode and size. The parent checks the
exact directory UID/GID/mode and verifies that all five public leaf files keep
their original inodes, bytes, size, ownership, modes and link counts. The root
synthetic preservation fixture reads only `/etc/passwd`, `/etc/group`,
`/etc/nsswitch.conf`, `/etc/pwd.db` and `/usr/bin/getent`; production pwd.db custody
remains metadata-only and mutation tests never open privileged password sources.
The fixed one-byte handshakes carry no source/helper contents.

The unchanged worker from the [edge matrix](M2-native-owner-source-edges.md)
confirms exactly `min(18, guard / 2)` preceding installed helper children have
reaped before each mutation. The owner must reject without partial/result
authority or a later child. Every acquired leaf/ancestor descriptor must return
EBADF, the lifetime must be closed, the cancellation hook complete and no child
or shutdown root remain. Only then may the parent restore original ancestor
ownership/mode on the same inode and recheck all leaves. Copied terminal owners
and sources reject revalidation, inventory and retry after restoration.
Registered cleanup handles partially failed mutations after the parent kills/
reaps a failed worker. The outer fixture records ancestor ownership/modes for
recovery and compares the original profile after the matrix and before teardown.

Metadata operations also change ctime and can alter ACL representations. These
are actual ancestor metadata faults, without independently isolating a detection
predicate. Ancestor inode/edge replacement, independent ACL/filesystem faults,
internal source-constructor races, full credential/helper failure and native
active-child/deadline/concurrent completion acceptance remain under #106.
The earlier leaf edge/metadata/content matrices keep their exact historical
receipts instead of being rerun: their shared worker and production are unchanged.

The [candidate receipt](M2-native-owner-ancestor-metadata-receipt-2026-10-11.json)
binds all 64 source/pin files, actual Go 1.27.2 metadata, a byte-identical
independent native rebuild/transfer and fresh patched FreeBSD 15.1-RELEASE-p4
runtime/package provenance. The ancestor matrix has 963 named passes
(960 workers); owner regressions add 17 named passes (16 workers), for
980 named passes and 976 reaped workers overall. The matrix confirms 9,072
installed getent reaps; regressions confirm 144 more and fixture-drain two
synthetic uncertain children. The existing 64-FD limit applies. Relevant host
race checks pass 380 named tests, preserving the standalone helper-child skip.
Required host/FreeBSD analysis and foundation/lint/68 regressions/redacted
secret checks pass.

Original ancestor inode/size/UID/GID/mode and every leaf inode/byte/size/ownership/
mode are verified per case. External registries are restored byte-exactly,
installed helper/runtime hashes remain unchanged and no edge leftovers remain.
Workers, descriptors, fixture/private directories and package cache are cleaned.
QEMU stops and reaps, its loopback listener closes, ephemeral keys are deleted
and the baseline checksum is unchanged. Current primary errata IDs match the
prior 31 reviewed IDs; dated source/license/advisory dispositions are reused only
after fresh installed bytes/manifests match. Earlier failures/skips and source/
package correspondence limits remain historical. No new source-to-installed-
binary reproducibility claim follows.

Direct worker exits do not aggregate coverage; there is no native owner coverage,
race, performance or availability claim. Host checks and cross-builds cannot
qualify this native matrix. [Core #107](https://github.com/gonz0w/aervium-core/issues/107)
stays blocked by full #106 acceptance; first-slice #105/target/lock/schema/database/
runtime gates remain open. AWS comparison and measured AMD64 performance stay
deferred. No dependency, workflow, API, format, installer or live-system change.
Rollback removes this test and dated evidence; historical receipts stay unchanged.
