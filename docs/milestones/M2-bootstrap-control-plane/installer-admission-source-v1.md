# M2 original-root installer source admission

This source refinement implements the first local custody portion of the approved
[offline installer route](installer-binding-v1.md) and
[same-identity database worker](database-worker-contract-v1.md). It adds no
execution permission, operator command, live authentication change or completed
installer/database authority. Refs [Core #111](https://github.com/gonz0w/aervium-core/issues/111)
and [#107](https://github.com/gonz0w/aervium-core/issues/107).

## Separate root custody prefix

The private `newInstallerStoragePrefix` binds native functions directly. It
accepts only the original finite context and explicit config path. The original
live action has at most 60 seconds; inherited case-sensitive `PG` variables,
missing deadlines, cancellation or existing process shutdown debt refuse before
source acquisition. No caller supplies credentials, descriptor, resource factory,
validity callback, role, DSN or replacement budget. Test substitutions are private.

Capture untainted real/effective/saved UID and GID zero before opening anything.
Retain a copied canonical group set (primary zero first, strictly increasing,
1–4096 members and each at most 2147483647). Recheck both triplets, taint and the
unchanged groups before and after complete source/lock work. The writer/migrator
owner still refuses root; the root prefix has a distinct private type and cannot
be passed to that owner.

Root the shared lifetime and partial holders before the first acquisition. Open
and retain the existing root-controlled configuration through the concrete
no-follow/read-only/FS/ACL holder. Freeze its parsed selection immediately after
read/validation, before any following credential/source callback. A replacement
through a retained Config pointer must not retarget acquisition. Reuse the eight
configured target anchors and one original existing environment-lock FD, with
nonblocking acquisition and the existing separation, security and source guards.
No path or configuration discovery, ownership/permission change, key read,
credential switch, helper, SQL or child launch is involved in this prefix.

All copies share the original terminal lifetime. Before each revalidation,
serialize through its nonqueued operation; original cancellation rejects late
success. Join in-flight source work and the original cancellation hook before
release. Close original controls once, then the target holder closes its original
handles with the environment lock last. Unconfirmed close retains remaining
outer ownership and strong process roots, returns shutdown-required and refuses
a successor. A later restored credential/source or successful callback cannot
revive authority or retry cleanup. Busy is reported only after confirmed cleanup.

The configured PGDATA target is an expected directory, not actual cluster/WAL/
tablespace authority. This prefix deliberately stops before authentication,
postmaster/start, cluster control, SQL child, wrapping key, catalog or state access.
It registers no provision/start/status command.

## Current-cluster collector inputs

The private byte parsers are necessary inputs for the next retained native
collector, not detached success proofs or installation receipts. They consume
bounded supplied bytes only; no file/process lookup or database call occurs.
The accepted implementation profile is PostgreSQL 18.6, amd64 little-endian.

A complete `pg_control` image is exactly 8192 bytes. Control version is 1800,
catalog version 202506291, target structure extent 296 bytes and CRC offset 292.
Validate these versions, MAXALIGN 8, the float-format marker 1234567.0 and CRC32C
over bytes [0,292) before
accepting a nonzero system identifier. Ordinary checkpoint fields legitimately
change. The future collector must validate each bounded snapshot, retain stable
source identity/security and system identifier, and refuse corrupt/torn reads;
it must not freeze the whole-file digest or checkpoint timestamps across uses.
Block/WAL/segment/name/index/TOAST/large-object/pass-by-value/checksum and other
backend/storage compatibility are not admitted by this identifier parser. They
still require the separately reviewed native build profile and complete catalog/
storage checks. See the pinned [control declarations](https://raw.githubusercontent.com/postgres/postgres/REL_18_6/src/include/catalog/pg_control.h).

The `postmaster.pid` parser admits 1–8191 bytes and exactly the upstream eight-line current
ready format, selected PGDATA, Unix socket directory and port, positive PID and
PostgreSQL startup metadata. The SysV metadata pair uses the upstream two unsigned
decimals, each space-padded to at least width nine with one separating space.
The listen-address field remains metadata and cannot
admit a TCP endpoint. Its timestamp is not FreeBSD kernel start identity. Neither
its PID nor a FindProcess lookup grants signal, Stop, Wait or child ownership.
See the pinned [PID-file declarations](https://raw.githubusercontent.com/postgres/postgres/REL_18_6/src/include/utils/pidfile.h).

The [concrete collector source](installer-native-collector-v1.md) retains the original no-follow PGDATA/global/
control/PID/auth/socket chains; independently query one fixed original PID under
the pinned FreeBSD kernel ABI; freeze and recheck its kernel start identity and
exact configured credentials; then compare the listener PID and later SQL claims
against those native sources. Kernel and PostgreSQL startup clocks must not be
assumed equal. This supplies current-installation coherence within the existing
trusted root/administrator boundary, not historical cluster continuity across
invocations. No new independent installation-identity format is introduced here.

Loaded authentication policy, external-storage exclusion, actual cluster custody,
complete catalog baseline and original native source/cleanup qualification remain
separate mandatory gates. Current source discovery cannot substitute for those
facts. Missing or mismatched provenance must refuse before SQL authority.

## Product integration still required

The [native collector and fixed root/postgres worker source](installer-native-collector-v1.md)
now compose under this lifetime with DB-before-outer-lock cleanup; their native
qualification and the complete activation gates remain mandatory. Only complete authority and catalog/state/clock/key admission
may enter the already specified registration, confirmed outer state and exclusive
one-time profile sequence. Restart must load complete compatible persisted state;
the finite admission prefix is not a steady service lifetime. Commands remain
unregistered until these functional and native gates pass.
