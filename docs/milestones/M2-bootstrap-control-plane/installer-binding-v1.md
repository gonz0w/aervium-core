# M2 fixed offline installer database binding v1

Status: direction approved by the maintainer on 2026-10-20: map local OS root to
the existing PostgreSQL administrator, independently verify socket and cluster
provenance, preserve runtime grants. Refs [Core #111](https://github.com/gonz0w/aervium-core/issues/111).
The earlier trusted offline installer choice is already admitted by
[operator v1](operator-contract-v1.md); this amendment specifies its separate
database route. Source design/comparison implementation supplies no permission
for live auth edits, credentials, native execution or runnable provisioning.

## Fixed route and existing authority

Select the existing literal SQL administrator `postgres`, with existing LOGIN
and superuser authority and ownership of the selected database. Absence or any
mismatch refuses; never create a role, set a password, add membership, elevate
an ordinary role or change the four application roles/grants.

The original installer has real/effective/saved UID and GID zero, no taint and
an unchanged bounded canonical primary-plus-supplementary group set. No UID/GID
switch, su/setuid child handoff, role option or online root service is admitted.
The [2026-10-22 source amendment](database-worker-contract-v1.md) permits only a
same-root fixed database worker with joined cleanup; it does not transfer installer
authority, keys or locks or authorize any actual execution.
The existing writer/migrator identity owner continues to refuse root.

Derive exactly one Unix route from the existing parsed configuration:
`socket_dir/.s.PGSQL.<port>`, the selected database, and SQL user `postgres`.
There is no administrator config member, DSN, password, DNS/TCP fallback or
alternate socket. Refuse every existing case-sensitive `PG` environment name.
Expected authentication files are `data_dir/pg_hba.conf` and
`data_dir/pg_ident.conf`; relocated/unreviewed files refuse this profile.
Both derived full paths must fit the existing 1,023-byte native pathname bound;
PGDATA longer than 1,009 bytes refuses rather than returning an unusable route.

The one selected-database HBA record is `local "<database>" "postgres" peer
map=aervium_installer_v1`, with one LF. The ident record is
`aervium_installer_v1 root postgres`, with one LF. Database identifiers always
remain quoted literals: names such as `all`, `sameuser`, `samerole` and
`replication` cannot widen the rule. The component emits expected record bytes
only; it writes no configuration file or output sink.

## Independent provenance and refusal

Peer authentication obtains the client's OS identity from the kernel and may
map that name to a SQL user. It does not authenticate the server or storage.
[PostgreSQL peer documentation](https://www.postgresql.org/docs/18/auth-peer.html).
HBA uses its first matching record, and a local record does not select a socket
pathname. Pin effective ordering and independently bind the original socket and
cluster; successful login is not their proof.
[HBA documentation](https://www.postgresql.org/docs/18/auth-pg-hba-conf.html),
[user maps](https://www.postgresql.org/docs/18/auth-username-maps.html).

Native ownership must retain independently inspected config, no-follow directory/
socket/data/auth-file edges, accepted FS/ACL/mount/source identities, original
process/start identity, cluster control identity and original locks. Expected
values come from reviewed installation sources, never observed SQL, downloaded
latest-main, copied receipts or supplied success booleans. Bind whole HBA/ident
source digests, effective literal records and positions (1–4096), including any
preceding matching rule/include expansion. Unreviewed sources/order, broader
rules, source errors or missing observations refuse.

The portable `Plan.CheckAuthenticationSources` checks supplied whole-file bytes
against independently expected provenance; it opens no source. Each source is
1–65,536 bytes, ends in LF and has at most 4,096 physical LF-terminated lines.
Only printable ASCII, horizontal tab and LF are accepted; backslash refuses
everywhere, including comments. Blank lines and whole-line comments are allowed.
The selected records must occur exactly once, with their exact canonical bytes.
Hash every original byte, including comments/whitespace and final LF, and compare
the selected physical line numbers with independent expectations.

This deliberately narrow source profile accepts other HBA records only as five
space/tab-separated fields: `local <literal-db> <literal-user> peer map=<name>`.
Names are 1–63 ASCII letters/digits/underscores, starting with a letter or
underscore. Database/user literals may have one pair of double quotes; unquoted
`all`, `sameuser`, `samerole`, `samegroup` and `replication` refuse. An unrelated
record must be disjoint from the configured database/`postgres` pair and cannot
use the installer map. Other ident records have three unquoted names under the
same lexical limits; selector names, installer-map reuse and include directives
refuse. Ordinary runtime/migrator maps remain representable. Inline comments,
host rules, other methods/options, includes, continuations, regex/list/group/file
expansion and all unsupported syntax refuse, before or after the selected rule.
This is a conservative subset, not a general PostgreSQL configuration parser or
approval of unrelated authentication policy. Actual loaded configuration and
independent retained-source checks remain native responsibilities.

Detached comparison requires postgres-owned socket directory 0750 and socket
0770 under configured socket GID, separate postgres-owned data directory
0700/private GID, and distinct single-link postgres-owned auth files 0600 under
that private GID. Native ancestor/ACL/FS/alias rules still apply independently.
All five observed nodes have pairwise distinct device/inode identities, even
when supplied expected and observed metadata agree on an alias.
Original postmaster PID, nonzero process start identity, configured postgres UID,
private GID and nonzero cluster system identifier must match independent native
observations. LOCAL_PEERCRED's cached listener PID is not current liveness:
compare the separately observed original process/start too.

Read-only SQL observations must agree on `peer:root`, original session/current
user `postgres`, existing administrator attributes, database and owner, socket
directory/port, data/auth-file paths and system identifier. Correct SQL claims
cannot excuse wrong native provenance. Missing/zero, replacement, reused PID,
changed source/order, foreign target, taint/mixed identity or changed groups
refuse. No trust/identity fallback is available.

## Delivered comparison boundary and remaining native gates

The public `internal/installerbinding` APIs derive immutable detached expectations
and compare complete metadata/bytes. They open no file/socket, invoke no helper
or SQL, create no account/credential and return no owner, lease, native proof or
cleanup receipt.
Copies remain metadata. This coherent source slice does not promote disposable
pgx worker/observer or the root-refusing writer/migrator owner into a product
administrator adapter.

The next private source component retains read-only HBA/ident handles under the
same plan. Its fixed constructor derives only the two admitted authentication
paths, captures original untainted root UID/GID/groups and refuses unsupported
hosts. FreeBSD 15.1/amd64 source walks each component no-follow, read-only,
nonblocking and close-on-exec. Root-owned safe ancestors and the exact expected
postgres-owned PGDATA/auth nodes must pass the existing local ACL-disabled UFS
or constrained ordered ALLOW-only ZFS profile. No pathname fallback or auth-file
write is available. Original descriptor metadata, FS/ACL and every no-follow
parent edge are retained and revalidated before/after complete bounded reads.
Whole-file content hashes and literal rules/positions use the existing verifier;
a same-inode content change cannot be excused by unchanged detached node fields.

The holder is private, has no production caller and returns no source handles,
byte buffers, installation permission or database authority. Synthetic open/root
operations are unexported test seams; the fixed constructor binds native calls.
Expected provenance remains independently admitted metadata, never manufactured
from these reads. Acquisition provides only this component's read/guard result;
it does not bind the original config, socket, postmaster, cluster, targets or
locks and does not establish the server's loaded authentication policy.

The holder owns a complete value copy of the original plan before any source/
credential callback; replacing the caller's Plan cannot retarget a later open or
change a retained check. Value copies of the holder share one terminal lifetime
and one nonqueued operation. Use the
caller's original bounded context, with no new or renewed action budget. Capture
original root credentials before opening and recheck them before/after every
complete read/guard operation. Cancellation invalidates immediately; native open,
read and close calls can block despite cancellation and are joined before their
original descriptors are released. Late results refuse. Strong process-local
roots retain partial acquisitions, pending operations and uncertain cleanup.
Release each original descriptor once, in reverse order, without retrying a failed
close or looking up the pathname again. Repeated/concurrent close joins the same
cleanup and stopped/running cancellation hook. Unconfirmed cleanup is sticky,
retains the component root and refuses new acquisition until process shutdown;
there is no repair/reset method. This supplies no outer lock-release permission.

Source delivery uses synthetic acquisition/fault tests and native-source analysis/
cross-compilation only. FreeBSD ABI/FS/ACL/syscall behavior, actual retained-source
substitution and cancellation/cleanup still require separate native qualification.
No new fixture execution or historical-receipt promotion follows from this code.

OP-N01/02/07 must later qualify original root entry, effective peer mapping,
independent original socket/process/cluster/config custody and cancellation at
each private use. Retain original 60-second action/five-second attempt bounds,
four-connection total, nonblocking original locks, joined workers/SQL and DB-before-
environment-lock release. Unconfirmed cleanup retains ownership and refuses
success/retry; this comparator supplies no cleanup permission.

Runtime grants, compiled install SQL, current source inventory/null native catalog
baseline, prior receipts and disposable fixture routes remain unchanged. Complete
catalog/identity/custody, actual database adapter, durable phases and client/resource
acceptance remain required before command registration. Portable passes close no
native #110/#111/#112/#113/#105 acceptance gate.

The [native collector/root-worker source continuation](installer-native-collector-v1.md)
now retains current cluster/process/auth/socket sources under the original root
lifetime. Its detached baseline and fixed SQL comparisons still do not qualify
loaded authentication, complete backend/storage/catalog or usable provisioning.
