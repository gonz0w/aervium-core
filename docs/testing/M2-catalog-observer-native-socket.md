# M2 fixed observer socket and namespace custody

[Core #292](https://github.com/gonz0w/aervium-core/issues/292), parent
[schema gate #110](https://github.com/gonz0w/aervium-core/issues/110).
Base: merged Core PR #291, signed canonical
`9db3756ef9a762320d628131e56e07a656642a38`; reviewed head
`486ef84efba7ea1f89e8937225144948cfb75e34`, full CI 38988570438 PASS.
Requirements M2-STATE-002, M2-UPGRADE-002, M2-OPS-002, M2-BUDGET-001;
[LC06–12](../milestones/M2-bootstrap-control-plane/catalog-installed-fixture-custody-v1.md),
[LC Test Design](../milestones/M2-bootstrap-control-plane/catalog-installed-fixture-custody-test-design-v1.md),
[FC observer](../milestones/M2-bootstrap-control-plane/catalog-role-fixture-control-v1.md),
[native socket protection](../milestones/M2-bootstrap-control-plane/dependency-native-admission-2026-10-10.md)
and approved PRD/EDD/TDD remain authoritative.
[Source/build receipt](M2-catalog-observer-native-socket-2026-10-16.json).

## Fixed connection and retained namespace

The isolated module's private FreeBSD/amd64 composition fixes native child custody,
source/parent/fd3 admission, one transport and the existing roleobserver driver.
Only authenticated root admit plus clean EOF can reach the dial callback. Its
expected socket/server values come from that held, root-authenticated target;
the workload backend PID remains query-only. No caller path, process lookup,
credential/driver override, installed entrypoint or native dispatch is added.

The transport registers a strong shared state before namespace acquisition. It
holds five no-follow/CLOEXEC descriptors: `/`, `/var`, `/var/run`, the fixed
`/var/run/aervium-schema-fixture` directory and its `.s.PGSQL.55434` socket vnode.
The directory is the admitted postgres/socket-GID mode 0750, denying ordinary
peers creation/unlink. The socket must match the authenticated target's actual
kind/dev/inode/postgres UID/socket GID/mode 0770/zero flags. Every retained node
and walked edge is rechecked, including local UFS/ZFS filesystem identity/flags
and exact permitted ACL. Directory/socket size, link count and timestamps are
not treated as immutable content; no socket bytes or private PGDATA/password
contents are read through these metadata handles.

The socket leaf uses source-reviewed FreeBSD `O_PATH=0x00400000`, which retains a
vnode without opening the socket data endpoint. Stat/statfs/ACL observations use
that descriptor. The existing filesystem/ACL inspector is shared without changing
profiles 0–5. A separate socket ACL profile permits/requires group read/write/
append/execute (0x39) plus read metadata, denying group ACL/owner/attribute/delete
mutation and other access. The namespace retains its stricter read/execute group
policy. All original/partial descriptor closes are attempted once in reverse;
errors preserve uncertainty instead of retrying possibly reused numbers.

There is one `DialContext` to the absolute fixed Unix path, bounded by the original
<=5-second context. Pinned Go creates a nonblocking/CLOEXEC socket atomically.
Readback independently checks those flags, Unix stream type, kernel peer path
and cached listen credentials. Guard/Close uses the owned net.Conn and its
RawConn.Control reference; no integer descriptor or parsed PID is reconstructed
later. After actual stream Close, guards **never query that closed connection FD**;
they keep checking retained namespace/leaf/edge records until final transport
close. Copies share the same stream/source close records, watches and terminal
state. Earlier I/O deadlines cannot be cleared or extended into success.

## Source-reviewed cached peer credentials

The pinned official FreeBSD snapshot is
`893c7c99b60dd500a1ad30de667713e2400de15a`.
[O_PATH/open semantics](https://github.com/freebsd/freebsd-src/blob/893c7c99b60dd500a1ad30de667713e2400de15a/sys/kern/vfs_vnops.c),
[path-descriptor operations](https://github.com/freebsd/freebsd-src/blob/893c7c99b60dd500a1ad30de667713e2400de15a/sys/kern/vfs_acl.c),
[xucred layout](https://github.com/freebsd/freebsd-src/blob/893c7c99b60dd500a1ad30de667713e2400de15a/sys/sys/ucred.h),
[group conversion](https://github.com/freebsd/freebsd-src/blob/893c7c99b60dd500a1ad30de667713e2400de15a/sys/kern/kern_prot.c)
and [listen/connect credentials](https://github.com/freebsd/freebsd-src/blob/893c7c99b60dd500a1ad30de667713e2400de15a/sys/kern/uipc_usrreq.c)
are bound by hashes in the receipt, along with other ABI/ACL files and the pinned
Go distribution sources. No raw upstream source is copied into this repository.

On FreeBSD/amd64 xucred v0 is exactly 88 bytes: UID offset 4, group count offset 8,
effective GID offset 12, supplementary groups offset 16 and cached PID offset 80.
The kernel zeroes padding/unused groups. `cru2x` stores the effective GID separately,
then the complete supplementary set: the primary GID may therefore occur twice.
The admitted postgres private+socket set encodes three entries, not two. The
bounded decoder compares all expected values, zero padding and unused groups;
wrong version/size/count/groups/UID/PID rejects. Native acquisition restricts the
OS release to the admitted 15.1 family; it does not qualify a running patch level.

Crucially, the server peer record is captured at **listen** and copied at connect.
It compares to the root-authenticated held postmaster record; it is not a fresh
backend credential capture, process handle, saved-ID/taint check or liveness/PID-
reuse guarantee. Repeated getsockopt cannot promote it into those claims. Source/
edge comparisons are not atomic path-to-connected-vnode proof against a malicious
trusted namespace owner. Real root-held server/source/library, SQL/backend-to-OS
and post-join ESRCH evidence remain separate.

## Joins, tests and qualification boundary

Stream Close retains namespace descriptors through the driver's closed frame,
child/source cleanup and final transport guard/close. The observer's independent
root holds those final callbacks and watches; late stream/namespace close or
metadata nil after cancellation cannot publish local frames. Partial hold/dial,
missing resource, inspection/close failure or shorter I/O wall suppresses success
and retains failed roots. No retry/replacement or GC release path exists.

Host race tests exercise independent xucred bytes (including duplicate primary
GID and hostile padding/count/PID), shared copies, post-stream namespace guards
without stale-FD inspection, partial/nil hold/dial, every pending acquisition/
guard/stream/namespace join, cancellation/GC, deadlines and child result suppression.
Both peers run the real isolated pgx driver against independent fake PostgreSQL;
namespace changes after driver completion and final namespace close errors reject.
Filesystem/kernel/peer/source providers remain synthetic in those lanes; net.Pipe
is not native Unix-socket or SQL evidence. Native ACL/context tests are compile-only.

Foundation, focused race, host/FreeBSD static/security/vulnerability and isolated
driver checks pass locally; conservative full PR CI records the exact signed
candidate. The explicit copied inventory, expanded Core graph and unexecuted BSD
library/test artifacts are in the receipt. External four-runtime/fifteen-selected
module graph, notices, driver SQL/budgets/locks and frozen worker remain unchanged.
An initial platform function-name collision and formatting refusal were corrected
before passing native checks, without a waiver or execution fallback.

This component supplies **no installed executable or executed native result**.
Complete runtime FD/entry/stdio tracing, three-tool/build/profile/binary authority,
actual source/ACL/socket/credential/cross-process/SQL/server/backend/ESRCH cases,
same-VM preparation/SSH/key/host custody, two installations/different OIDs and full
LC/FC/PO/BK/RS/C/M/resource/catalog/runtime/operator/public/browser/release remain
open. Exact candidate/profile/measurement review precedes any new guest execution.
No full native row or #76/#104/#105/#106/#110 gate closes. AWS comparison and
dedicated AMD64 performance remain deferred. No runtime module, workflow, service,
deployment or live-system change.
