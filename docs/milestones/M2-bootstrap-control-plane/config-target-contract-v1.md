# M2 initial configuration and target ownership — version 1

Status: Admitted, 2026-10-10; owner @gonz0w.
Accepted through [Core #85](https://github.com/gonz0w/aervium-core/pull/85), merge
`ae1b3897ac85495a080d229c62f785640d1751bc`.
Review issue: [Core #84](https://github.com/gonz0w/aervium-core/issues/84).
Parents: [PRD](PRD.md), [EDD](EDD.md), [TDD](TDD.md),
[admitted key/envelope v1](key-envelope-format-v1.md).
The isolated reader is maintainer-merged through
[Core #83](https://github.com/gonz0w/aervium-core/pull/83), revision
`6a6234b4ece5fea5cad99d1967bbb77bf9a4fd44`.

This admitted contract makes the initial configuration grammar, filesystem target checks
and ownership guards concrete. Admission permits their isolated
implementation; it does not enable provisioning, a database schema, secret
payloads, backup formats or durable listeners. Those retain their review and
integration gates. The existing native reader/receipt remains read-only evidence.
No runnable command, file, OS account, database role or dependency is added here.

## Explicit configuration grammar

One UTF-8 JSON object, 1–16,384 bytes including whitespace, exactly these
case-sensitive decoded members; every field is required and has no implicit
operator default. Objects have exactly the members in the table. Reject unknown
or duplicate decoded names, malformed UTF-8/BOM/surrogates, missing/null values,
wrong types, extra top-level values and trailing non-whitespace. Bound nesting
to two object levels; there are no arrays. Integers use unsigned decimal integer
tokens without exponent/fraction/sign; booleans/quoted integers reject. Valid
JSON string escapes are decoded before field/value/duplicate checks.

| Object | Exact members and values |
| --- | --- |
| root | `format`, `version`, `account_id`, `owners`, `database`, `paths`, `listen` |
| root scalars | `format` = `aervium-durable-config`; integer `version` = 1; `account_id` = exactly 12 ASCII decimal digits |
| `owners` | `writer_uid`, `migrator_uid`, `postgres_uid`, `operator_gid`, `socket_gid`: integers 1–2,147,483,647; the three UIDs are distinct and the two GIDs are distinct |
| `database` | `name`: 1–63 ASCII bytes matching `[a-z][a-z0-9_]*`; `socket_dir`: absolute path at most 80 bytes; `port`: integer 1–65,535; `data_dir`: absolute existing directory path |
| `paths` | `control_dir`, `state_dir`, `key_file`, `backup_dir`, `export_dir`, `profile_dir`: absolute paths; all except `key_file` name existing directories |
| `listen` | `iam_port`, `sts_port`: distinct integers 1,024–65,535; both hosts are fixed to IPv4 `127.0.0.1` |

For this initial config profile, paths use only ASCII letters/digits and
`/._-`, are 2–1,023 bytes and have components at most 255 bytes. Reject NUL,
empty components, `.`/`..`, trailing slash, root itself, symlinks and expansion.
This narrower operator grammar does not change the existing reader's grammar.
Derive the key directory from `key_file`'s final parent; never infer it from
an environment variable, current directory, home directory or temporary bundle.
The configuration file's name is exactly `config-v1.json` under `control_dir`.
The lock name is exactly `environment.lock` in that same directory.

No DSN/URI, password, key bytes, profile, TLS override, arbitrary driver parameter,
role override, hostname, alternate socket, dynamic port, pool/deadline override
or include-file is accepted. Ordinary database roles are fixed to `aervium_runtime`
and `aervium_migrator`; the separate approved [offline installer binding](installer-binding-v1.md)
fixes existing administrator `postgres` without a new config member. The pool/connection
budget remains four total; request/dependency attempts remain five seconds.
The approved quotas, backlog limits and operator budgets cannot be enlarged
through config. The account ID is an expectation, not replacement DB authority.
The initial DDL must separately bind the environment/account/schema identity
and cluster/storage provenance before startup or any durable write.

An eventual canonical writer emits compact ASCII JSON in table order (nested
members in listed order), integer decimal tokens and one final LF. This defines
config encoding only; no automatic config writer, installer or rewrite-on-read
is admitted. Existing valid member order/JSON whitespace may be read without
normalization or edits. Config contains deployment metadata, never secrets.
The [canonical synthetic example](config-target-v1.example.json) illustrates
member order and disjoint path spelling only. Its IDs, ports and paths are test
values, not installed accounts, a usable deployment or native custody evidence.
Do not install it as a production/lab configuration without the later reviewed
installation, schema and ownership qualification.

## Configuration custody and OS identities

The control directory is root-owned, exactly 0750 with `operator_gid`. Config is
a root-owned single-link regular file, exactly 0640 with that GID and bounded
size. The preinstalled lock is root-owned 0640 with that GID, regular,
single-link and empty. Neither authorized non-root identity can change/remove
these entries. Root-owned ancestors have no special bits or group/other write.
The operator group is dedicated to the writer and migrator; its installed
membership/primary-group inventory is part of native deployment qualification.
PostgreSQL and unrelated users must not join it. Root remains a trusted installer.

The [admitted local identity/group refinement](local-identity-contract-v1.md)
specifies complete public inventory, primary-group membership, libc consistency,
kernel credentials and retained lookup custody. Its stricter installation and
bounded base-helper profile was admitted through Core #91. The
[portable components](../../testing/M2-local-identity-components.md) implement
isolated comparisons; native lookup/helper/custody qualification remains open.

Read config on an inspected no-follow, close-on-exec, nonblocking descriptor
through retained component descriptors. Before using parsed values, bind the
file/directory GID to the parsed `operator_gid`, admit the complete ACL/FS profile,
compare pre/post read metadata and revalidate every walked edge. The only
permitted non-owner data access on control files is operator-group read; the
control directory grants that group read/search and no mutation. Everyone may
have ordinary metadata-read rights only. On ACL-bearing ZFS, require the same
conservative ordered owner@/group@/everyone@ ALLOW representation as the reader,
with these explicit control-object rights; no named/inheriting/unknown ACLs.
ACL-disabled local UFS is the other initial profile. Unsupported FS/ACLs reject.
This is a new custody profile to qualify, not existing native-reader evidence.

Normal application/start/status processes run as the admitted non-root writer;
migrator remains limited to its separately reviewed offline workflow. The
[operator v1 amendment](operator-contract-v1.md) selects the existing trusted offline
root installer for first-account provision, explicitly replacing the former
writer-provision assumption. Its separate fixed administrator binding/native
custody must be qualified before registration; it cannot use the non-root owner as
root proof. Runtime SQL privileges remain unchanged. Require original fixed
identity and installed agreement; no setuid switch, root runtime, inherited
privilege escalation or user-selected DB role is supported.
The migrator does not gain key/profile access through this shared control group.
Private directories/files retain writer ownership and 0700/0600 respectively.
Root installation/config changes require stopped processes and acquisition of
the existing environment lock. No application action creates/replaces the lock
or uses root permissions to repair an unsafe/missing target automatically.

## Target separation and descriptor authority

Admit these directory anchors: control, state, key parent, database data, private
socket, backup, export and one-time profile. They are pairwise disjoint: identical
or nested anchors reject. Control/config/lock entries are the intentional same-
anchor exception; key bytes have their dedicated key anchor. Service-owned
anchors are exactly 0700/writer UID. Database data remains 0700/postgres UID;
the socket directory is postgres-owned 0750 with `socket_gid`, retaining the
separately admitted read/search profile with no application mutation rights. The
installed socket-group identity/membership is checked separately from the
control group; joining it does not select or authorize a database role. Socket connection permissions do not authorize
directory-entry creation or replacement. No ACL grants broaden these caps.

First compare whole path components for equality/ancestry; `/keys` and
`/keys-old` are siblings, not a prefix collision. Then walk no-follow from root
and retain inspected directory descriptors, metadata, active ACL and FS identity.
For each pair, reject either anchor's device/inode identity appearing anywhere
in the other's inspected chain, even when the strings differ. Compare existing
file endpoints too; reject alias/hard-link identity and multiple link counts.
Ancestors are root or the anchor's admitted owner, without special bits or
group/other mutation access, including effective ACLs; unrelated owners reject.
Key ancestors retain the existing reader's root/writer rule. Final-leaf ownership
never authorizes traversing an unsafe parent. Common ancestors above both anchors
are allowed. Nullfs/union/remote/unknown
mount profiles reject; lexical checks alone never establish separation.

A service may inspect a postgres-owned final data directory without being able
to read it. FreeBSD's [O_PATH contract](https://man.freebsd.org/cgi/man.cgi?query=open&sektion=2&format=html)
permits metadata/ACL inspection on a path descriptor; that is the proposed
native final-leaf mechanism. Require no-follow/directory/close-on-exec, inspect
that FD and verify the final no-follow edge. Do not use it for key reads or flock,
or reopen it into a readable data descriptor. Native non-root tests must prove
that metadata checks succeed while reading/traversing PGDATA remains denied.
An inaccessible intermediate component rejects; do not relax PGDATA permissions.

These anchors describe actual storage, not arbitrary operator labels. The exact
cluster-path binding must be proved in the DDL/deployment integration gate; if
it cannot be verified without excess runtime privileges, startup remains blocked.
Initial cluster admission must exclude external tablespaces, relocated/symlinked
WAL and archive/temporary storage outside the declared data anchor. Do not claim
separation from a checked `data_dir` while allowing PostgreSQL to write to a key
anchor through another storage path. No broad server-file or superuser grant
is justified by this config proposal. Narrow identity/provenance access needs
its separate DDL review and native proof. The trusted DB administrator/host
boundary remains the EDD's boundary; this is not protection from root/DB compromise.

All directory anchors exist before application admission. Missing final key,
profile or operation artifact is represented by an inspected parent FD plus
one validated name, not by resolving a nonexistent path. Only a later admitted
creation action may create it exclusively. Before every planned write, validate
all relevant guards/edges/endpoints and recheck separation. Perform the write
relative to retained parents, never a new unrestricted pathname lookup. After
an admitted replacement/create/flush, rebind that expected endpoint and its expected parent entry-metadata changes;
security fields and other edges remain fixed. Revalidate; unexpected changes fail closed. No mkdir-all, cleanup of unknown
entries or automatic retry. Per-action exclusivity/emptiness/flush/recovery rules
remain in the admitted lifecycle contract and later operator implementation.

## Environment and database ownership guards

Open the existing inspected lock read-only, no-follow/close-on-exec/nonblocking;
check its file, parent, owner/GID, mode, link count, empty size, FS and ACL profile.
Take `flock(LOCK_EX | LOCK_NB)` once on that same FD. Revalidate the final entry
and all guard metadata after acquisition. Busy returns a fixed classification
immediately; do not queue or consume a DB connection while awaiting this lock.
Hold the FD through full admission, operation/service lifetime and shutdown.
Never use a PID's apparent liveness, a timestamp, O_EXCL file existence or an
O_PATH descriptor as a replacement lock. Never unlink/recreate a stale lock:
normal exit/crash releases the kernel lock, not the inode. Root control changes
must preserve that inode. Child processes inherit no lock FD; no dup/fork lock
sharing is admitted. Qualify read-only exclusive flock on each native FS profile.
[FreeBSD flock](https://man.freebsd.org/cgi/man.cgi?query=flock&sektion=2&format=html)
is advisory, so all approved writers must cooperate; metadata revalidation
and protected directory entries are still required.

To prevent two admitted control paths for the same database from admitting
competing writers, propose a per-database session guard after filesystem locking:
`SELECT pg_catalog.pg_try_advisory_lock(1095062102, 1)` (two int32 key space;
first integer is ASCII `AERV`). Use one dedicated verified connection, acquire
once, retain until shutdown, never return it to a pool or reconnect/reacquire
silently. False is busy; error/unknown acquisition admits no mutation or listener.
This guard is separate from the existing account-anchor `FOR UPDATE` requirement
in every authority transaction. Initial provisioning before that row exists and
future offline schema actions must hold the same session guard. The exact DDL,
role grants and bootstrap sequence still require their separate review.
PostgreSQL's [advisory lock contract](https://www.postgresql.org/docs/18/explicit-locking.html#ADVISORY-LOCKS)
and [try-lock function](https://www.postgresql.org/docs/18/functions-admin.html#FUNCTIONS-ADVISORY-LOCKS)
provide primitives, not proof of Aervium's ownership implementation.
The [18.6 lock-tag source](https://github.com/postgres/postgres/blob/REL_18_6/src/backend/utils/adt/lockfuncs.c)
binds both key forms to the current database; this guard does not fence writers
connecting to different database authorities. Environment/storage identity
mismatch must therefore reject independently.

The guard connection counts toward four total connections, leaving at most one
outer authority transaction, one confirmed reservation and one exporter
connection. External native utilities also count against this budget; offline
workflow review must allocate their connections explicitly. Connection loss or
uncertain guard liveness cancels new admission, makes readiness false and drains/
stops the process while retaining the filesystem lock. It cannot claim a pending
DB commit rolled back or continue file mutation. Release database guard/connection
only after active work is stopped, then close the file lock last. Failure in
cleanup suppresses success and preserves an owner-only recovery classification.

## Connection and operator admission order

The proposed initial executable grammar is
`aervium-ctl <provision|start|status> --config <absolute-config-file>`.
There are no shorthand, positional overrides, implicit config discovery, DSN,
secret flags or automatic developer import. These commands are not implemented.
Backup/restore/rotation/migration flags and artifact encodings need separate
reviews before their commands exist. This proposal does not add Admin HTTP APIs.

Admission order is: bounded argument/config read; caller identity and config
custody; target/FS/ACL separation; environment lock and revalidation; explicit
peer DB connection and session guard; authoritative DB/environment/schema and
storage-path checks; key/envelope/time-watermark admission; then the separately
reviewed action. Any failure starts no listener or replacement state. Provision
still needs admitted DDL/payload/profile and creation/flush/counter integration.
Status attempts ownership nonblocking; busy means another operation holds the
guard, not proof of a healthy writer. It performs no key/state creation, sends
no signal and does not bypass ownership to read authority. Detailed live-health
output remains a separate operator-status contract.

Reject inherited variables with the case-sensitive `PG` prefix before driver
configuration. Build pgx configuration from admitted fields only: one Unix
socket path derived from `socket_dir` and port, explicit database/fixed role,
no password/home/service-file discovery, no fallbacks, no TCP/DNS dial and no
arbitrary runtime parameters. Verify server OS peer UID against `postgres_uid`
before protocol use; verify client peer mapping, DB role privileges and required
flush settings on every new connection. Require `current_user` and `session_user`
to equal the selected role. PostgreSQL's
[`system_user`](https://www.postgresql.org/docs/18/functions-info.html)
reports authentication method/identity: require `peer:<admitted-local-OS-name>`
matching the UID's installed local account, and reject NULL/trust or other methods.
Qualify local UID/name lookup, peer mapping and these session observations natively;
a successful protocol handshake alone is insufficient. The admitted lab probe does not qualify
this product constructor or hostile file/peer scenarios. Libpq's
[requirepeer](https://www.postgresql.org/docs/18/libpq-connect.html#LIBPQ-CONNECT-REQUIREPEER)
describes a server identity goal; do not assume pgx implements that option.
The proposed Go/FreeBSD peer check needs pinned source review and native tests.
No schema-only identity is treated as proof of the actual storage-path binding.

Diagnostics use fixed categories, never config contents, raw errors/SQL, key
bytes, profiles, credentials, connection strings or captured command arguments.
Provision may report only its validated one-time profile path after confirmed
DB commit and exclusive profile delivery; failure after commit remains recovery,
not success/rebootstrap. The [operator v1 contract](operator-contract-v1.md) defines their exact byte,
phase and failure boundaries; actual SQL/crypto/custody integration remains open. No config/kernel/lock check on its own authorizes a durable write.

## Focused traceability and remaining admission

The following IDs refine existing TDD gates. The
[isolated portable component](../../testing/M2-config-components.md) implements
the byte/environment portion of M2-CONFIG-001 and lexical portion of M2-TARGET-001.
Their native portions and the other four IDs remain open.
They do not replace full lifecycle, public compatibility or milestone acceptance.

| Planned case | Required evidence / parent gates |
| --- | --- |
| M2-CONFIG-001 | Exact fields/token/path/size/depth/port/UID bounds, escaped duplicate aliases, malformed UTF-8, missing/null/unknown values and PG environment rejection; M2-OPS-001/002, M2-UPGRADE-002 |
| M2-CONFIG-002 | Inspected config read and change barriers; root/GID/mode/ACL custody, real/effective UID mismatch, unrelated operator group member rejection, unsupported platform/FS; M2-KEY-002, M2-OPS-001/002 |
| M2-TARGET-001 | Identical/nested components both directions, safe prefix siblings, different-string same-inode and cross-chain aliases, missing-final parent authority, unknown/union/nullfs/remote mount rejection; M2-KEY-002, M2-BACKUP-001 |
| M2-TARGET-002 | Non-root metadata-only PGDATA inspection with content/search denial; substituted leaf/ancestor, actual cluster/storage-path mismatch, external WAL/tablespaces/archive/temp paths reject; M2-KEY-002, M2-OPS-001 |
| M2-OWN-001 | Separate writer/migrator and second-process contention on one read-only lock FD; wrong owner/GID/type/link/mode/ACL, replacement edge, busy/cancel/error and crash-release without inode deletion; M2-BOOT-001/002, M2-OPS-001 |
| M2-OWN-002 | Two control paths/roles for one DB share session guard; rollback does not release it, independent sessions contend, connection loss/unknown acquisition suppresses admission, wrong server peer/SQL role/authentication method, four-connection accounting and ordered teardown; M2-OPS-001, M2-CRASH-001/002 |

Implement portable parser/plan checks after maintainer acceptance, then focused
native descriptor/identity/lock cases with disposable users and public-pattern
fixtures. Do not treat ordinary host skips or a cross-build as FreeBSD evidence.
Review the exact DDL/storage identity and typed payloads before DB integration;
review lifecycle/counter/profile delivery before provisioning. Authentication of
backup artifacts, restore authority reset, rotation/migration and final native/
client/resource evidence remain open. AWS and measured AMD64 performance remain
deferred. M1/C1/C2 and M2 first-slice acceptance are not claimed by this proposal.

The admission PR ran foundation/link/lint/secret checks only. The
[portable component](../../testing/M2-config-components.md) adds byte/lexical
evidence; native config custody, target identities and ownership guards remain
open. Product custody, configuration, persistence and connections retain risk-sensitive checks
when implemented; expensive whole-slice qualification is still batched.
