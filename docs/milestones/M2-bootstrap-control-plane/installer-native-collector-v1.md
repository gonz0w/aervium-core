# M2 retained installer native collector and worker composition

This source refinement connects the approved [root custody lifetime](installer-admission-source-v1.md),
[installer binding](installer-binding-v1.md) and [same-identity worker](database-worker-contract-v1.md).
It supplies no permission for native collection, database/child execution, credentials,
security-setting changes, installation or deployment. Native qualification and the
complete catalog/storage/key/clock/state/command gates remain mandatory.
Refs [Core #111](https://github.com/gonz0w/aervium-core/issues/111),
[#107](https://github.com/gonz0w/aervium-core/issues/107) and
[#109](https://github.com/gonz0w/aervium-core/issues/109).

## Original native installation sources

`installerbinding.NewNativeSources` is effect-free and owns a complete immutable
config/plan copy. `Open` attempts once under the original finite context; the
parent retains this concrete component before calling it. Unsupported hosts refuse
before acquisition. Private test operations cannot be supplied by a product caller.
Copies share one terminal state, original native sources and cleanup result.

FreeBSD 15.1/amd64 source opens five no-follow/read-only/CLOEXEC/nonblocking chains:
PGDATA/global/pg_control, PGDATA/postmaster.pid, pg_hba.conf, pg_ident.conf and the
configured socket. The socket leaf is metadata-only O_PATH. Original descriptors,
parent edges, mount/FS/ACL profiles, security metadata and both inode-to-path and
path-to-inode bindings are retained; substitutions/aliases refuse. The existing
ACL-disabled local UFS or constrained ordered ALLOW-only ZFS profile is unchanged.
PGDATA/global are postgres-owned0700 under one nonzero private GID distinct from
the socket GID; all four files are postgres-owned0600/single-link/flags0. Socket
parent0750 and leaf0770 retain the existing configured socket-GID profile. Safe
ancestors are root or the configured trusted postgres owner. Every derived path
must fit 1023 bytes: the full collector's `/global/pg_control` suffix limits PGDATA
to1006 bytes even when the standalone authentication comparison accepts1009.

Every acquisition/guard captures original root triplets/taint/groups before and
after work. The original action is at most60 seconds. Each Open/Snapshot dependency
uses one at-most-five-second context capped by the original remaining deadline,
set before its first native operation; no per-read/process/source renewal occurs.
The native holder retains the original action independently and each call also
checks its current attempt. Late results refuse even if timer notification lags.
Cancellation cannot prove interruption of a blocking syscall; the parent joins
that operation before original cleanup and retains uncertainty through shutdown.

Complete bounded reads use the existing exact [cluster-format inputs](installer-admission-source-v1.md).
Control snapshots require valid version/layout/CRC and a stable nonzero system
identifier; legitimate checkpoint content may change. PID bytes and both complete
authentication files freeze their original digests and literal record positions.
Directory content timestamps/link counts may change; original identity/security,
FS/ACL and every edge still must match. File replacement, torn/corrupt reads,
changed selected rules, unknown syntax, missing bytes or any late work refuse.

The collector derives its comparison baseline from these independently held
current native installation sources before SQL. It never takes expected values
from SQL, a copied receipt or caller-supplied success flags. This remains within
the approved trusted-root/PostgreSQL-administrator threat boundary. It does not
add a persistent installation identity or prove historical continuity across
separate invocations.

## Original postmaster identity

Read one fixed original PID from the bounded ready PID file and query only that
PID via the pinned FreeBSD kern.proc.pid ABI. Require exact1088-byte kinfo_proc,
configured postgres real/effective/saved UID and data-private real/saved/effective
GID, bounded reported groups, nonzero losslessly encoded kernel start identity
and admitted live states. Reject capability/group-overflow metadata, taint,
tracing, exit/killed and active-exec transitions. Freeze the reported group array;
this is a current kernel observation, not independent installed NSS inventory
qualification. Recheck sources and the exact original process after all reads.
A PID alone, FindProcess, elapsed time or the listener's cached PID is not liveness.

The [pinned kernel declarations](https://github.com/freebsd/freebsd-src/blob/893c7c99b60dd500a1ad30de667713e2400de15a/sys/sys/user.h)
are source inputs, not native evidence. Kernel ki_start and PostgreSQL MyStartTime
remain distinct clocks. No signal, Stop, Wait or ownership of the existing server
is constructed; only the actual newly launched database worker is owned by parent
Start/Wait when that execution is separately authorized.

## Fixed root worker binding

The root coordinator holds config/targets/environment lock, then native sources,
then the effect-free worker holder before its first operation. Its fixed private
constructor accepts no callback, source handle, role or authority override.
Original root/native guards surround installed-image/socket handoffs, request
write, guard checks and normal shutdown. The worker constructor rechecks the
original context, retained config, original root credentials and current native
snapshot; detached metadata cannot retarget that parent state.

Transient private protocol2 adds mandatory installer system-identifier/listener-PID
metadata. Writer packets must omit it. Missing/zero/foreign bindings, legacy
protocol1, mixed identities and malformed/canonicalization mismatches refuse.
The root child compares the actual connected Unix socket's cached listener PID
and postgres UID before sending database protocol bytes. The independently held
parent kernel start identity remains required around every handoff; cached PID
comparison supplies no server ownership or liveness by itself.

One fixed boolean SQL query retains all existing role/peer/database/flush checks
and compares data_directory, unix_socket_directories, port, hba_file, ident_file
and pg_control_system system identifier with the original native/config selection.
It reconstructs PostgreSQL's signed bigint system identifier as unsigned numeric,
so all nonzero uint64 values compare without truncation. Parameterized fixed SQL
is never supplied by a caller. Long paths occur once in the query's fixed CTE;
maximum admitted input stays within the existing4096-byte query/SET envelope and
540672-byte total send ceiling. Four total connection slots, one guard connection,
64 checks, message/receive/frame limits and original action bounds stay unchanged.
No DDL/DML, password, grant, key or command is added.

The parent's one five-second child attempt begins BEFORE pipe/source/Start
preflight; applying pipe deadlines cannot renew it after a slow guard. Buffered
Ready/Checked and final Wait results still require the same live original attempt.
On normal release confirm DB unlock/connection/child/pipe/hook joins first, then
native source closes, controls and target/file-lock-last release. Native Close
invalidates and joins original source operations, closes each original FD once
in reverse order and retains strong sticky roots on unknown close. Uncertainty
at any stage retains remaining outer ownership and refuses a successor. No saved
PID, reconnect, close retry, new timeout or historical receipt repairs it.

## Acceptance and durable workflow gap

This source path stops before activation. It does not prove the server's loaded
authentication policy, installed executable/backend/storage compatibility,
external WAL/tablespace/archive/temp exclusion, complete catalog baseline or full
original-entry/native resource qualification. Those observations must remain
independent; matching disk/SQL metadata cannot waive them.

The complete native catalog baseline remains null and refuses activation. Durable
registration and outer state transactions, wrapping-key/clock/reservation custody,
exclusive profile publication, complete persisted-state loading and the steady
service lifetime remain required. Provision/start/status are still unregistered.
No runtime is qualified by these source and pure composition tests.
