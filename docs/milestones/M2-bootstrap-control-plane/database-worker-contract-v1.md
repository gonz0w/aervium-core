# Fixed same-identity database worker v1

Status: source architecture approved by the maintainer on 2026-10-22. This narrowly
amends the earlier installer no-child-handoff rule for database work only. It
permits source implementation and non-operational checks; it authorizes no child,
database, credentials, installation, native fixture, security change or deployment.
Refs [Core #109](https://github.com/gonz0w/aervium-core/issues/109),
[#111](https://github.com/gonz0w/aervium-core/issues/111) and
[#105](https://github.com/gonz0w/aervium-core/issues/105).

## Fixed routes and ownership

The original root installer may use a same-root database child bound only to
existing SQL administrator `postgres`; the original non-root writer may use a
same-writer child bound only to `aervium_runtime`. There is no UID/GID switch,
role/DSN option, administrator override, authority transfer or key handoff. Parents
retain original credentials, configuration, targets, keys and the environment
file lock. Installer socket/process/cluster/auth-source provenance and unchanged
runtime grants remain mandatory. Detached request metadata cannot establish them.

All product pgx connections belong to these joined process boundaries,
within the existing four-total-connection allocation. The initial guard checkpoint
opens the dedicated guard connection, performs one
`pg_try_advisory_lock(1095062102,1)` attempt and finite guard checks, and stops
before complete catalog/cluster/key admission. The [restart source continuation](durable-restart-composition-v1.md)
adds fixed auxiliary transaction routing and full state hydration behind compiled
null native admission. No operator command or actual DDL/DML is enabled.
The finite prefix's original deadline is at most60 seconds; status remains at
most5. It does not implement a steady service lifetime or its admission handoff.

The child uses the existing admitted pgx5.11.0 dependency graph, an explicit
configured Unix route/database and fixed role. Before protocol use the actual
FreeBSD15.1/amd64 Unix stream must have the configured peer UID. Require exact
`peer:<installed-name>`, current/session user, database, role flags and flush
settings; no successful handshake replaces independent cluster provenance.
Reject PG inheritance, password/home/service discovery, fallbacks, TCP/DNS,
reconnect and cancellation redial. Every dependency/query uses at most5 seconds
and the original remaining deadline. Fixed SET statements refresh only admitted
session statement/lock timeouts within that same attempt; no durable state changes.
The transport refuses pgx's private fresh15-second cleanup-deadline extensions and
all secondary CancelRequest/fallback dials. Busy is preserved only after cleanup.

## Private installed image and IPC

The fixed executable is `/usr/local/libexec/aervium-db-worker`, root:wheel0755,
regular/single-link/flags0 and at most64MiB. Its separately cross-built SHA256 is
pinned in parent source; the child imports no parent custody package, avoiding a
self-hash cycle. Default/missing/mismatched pins refuse. The parent retains
no-follow read-only/CLOEXEC/nonblocking root/ancestor/image descriptors, admitted
local UFS ACL-disabled or constrained ZFS profiles and original bytes/edges. It
also retains the configured postgres0750 socket parent and0770 socket leaf with
socket-GID ownership, metadata-only O_PATH and the constrained group-connect ACL.
Original sources are revalidated immediately before/after Start and before request
handoff, around guard operations and before normal close. These are source checks;
native ABI/filesystem/execution/substitution proof remains unqualified.

Only three newly created private pipes become child stdin/stdout/stderr. No source,
key or lock descriptor, ExtraFiles, credential override, shell or PATH lookup is
used. Exact environment: PATH=/usr/bin:/bin, LANG=C, LC_ALL=C and
AERVIUM_DB_WORKER_DEADLINE_NS with the original canonical deadline. The executable
accepts no arguments; real kernel UID/GID/group/taint capture must match the
request, selecting root/postgres or configured writer/runtime without a role flag.

The request is a big-endian uint32 byte count, 1–65536 canonical JSON bytes:
version4, the existing public configuration encoded as bytes, original credential
metadata, installed peer name and the identical original deadline. Root requests
also require the original native system identifier/listener PID; writer requests
must omit that binding. Legacy versions1/2/3 refuse. The child
reparses/re-encodes configuration; duplicate/unknown/noncanonical fields, changes
or malformed identities refuse. No caller SQL, keys, plaintext, listener or credential input is
accepted. Fixed transaction requests carry public metadata or return encrypted
records; their exact limits are documented in the source continuation. These are transient private bytes, not a persistent format or proof.

Responses are exactly8 bytes: ASCII AEDB, version4, one code, two zero bytes.
Codes1–6 are Ready, Checked, Closed, Busy, Rejected and CleanupUnconfirmed. After
Ready the parent may send at most64 single-byte V checks, each requiring one
Checked response. The bounded transaction continuation also admits fixed `T`
requests, each consuming two of the same64 checks. The [fixed fresh outer stages](fresh-provision-source-v1.md) also use bounded `F` commands and the same check allowance. C followed by original-input EOF requests shutdown. Unknown,
extra, prefetched or truncated bytes refuse. Stderr has a one-byte failure budget;
any byte/read error invalidates and kills only the original child. No raw errors,
SQL, paths, credentials or server messages enter output/diagnostics.

The fixed wire send ceiling is540672 bytes:4096 startup reserve plus
(2*64+3)*4096 bytes for bounded query/SET envelopes. Source tests bound every
compiled envelope; existing fixture limits stay unchanged. Message-body, receive
and frame bounds retain the existing byte-framing primitives. No runtime override
or retry enlarges the byte/time/connection budget.

## Confirmed shutdown and integration gates

The child serializes all engine work. On normal close it positively confirms one
unlock on the same original guard session, local connection/transport cleanup,
and emits Closed. The parent additionally requires output EOF, expected zero exit
from original Wait, original stderr reader/cancellation-hook joins and every owned
pipe close, within the same attempt/original deadline. Child Wait alone is no
server-side release proof. No other connection/observer may manufacture success.

Graceful shutdown runs while the original lifetime is live. Parent cancellation
never renews a cleanup deadline. Missing/unknown unlock, protocol, process, pipe,
source close or hook completion retains the original file lock and strong state,
refuses a successor and requires process shutdown. Each original close is attempted
once; late completion, PID liveness, elapsed time or CleanupDone cannot revive an
owner or trigger an automatic successor worker.

The writer source composes this boundary with held config/identity/targets and
file lock. The child and metadata encoder implement the fixed installer route;
the [retained native collector/root composition](installer-native-collector-v1.md)
now implements the private installer parent path. Its original entry, loaded
authentication and complete native authority still require qualification. Neither route qualifies
full catalog baseline, actual PGDATA/WAL/tablespace binding, durable provision,
identity persistence, service startup/restart or release acceptance. Those remain
mandatory, with unavailable/unauthorized lanes marked NOT_RUN.

## Focused test design and traceability

| Requirement boundary | Source regression / observation | Mandatory native acceptance still open |
| --- | --- | --- |
| M2-CONFIG-001 / M2-ID-003/004 | Both fixed routes, copied config/groups, canonical frame/deadline, mixed UID/GID/peer and kernel mismatch refusal before engine | Actual installed parent/child identity and credential changes, original source/image custody |
| M2-OWN-001/002 | Single try-lock, positive same-session unlock source, Busy/cleanup precedence, original lifetime retention and lock-last release | Actual contention, lost session, unlock/connection cleanup and database authority |
| M2-TARGET-001/002 | Metadata-only original source/edge/FS/ACL inspection source and native-source cross-compilation | Real aliases/substitutions, filesystem/ACL/pipe/syscall behavior and actual PGDATA/WAL/tablespace binding |
| M2-OPS-001/002 | Exact environment/route/parser, finite per-attempt/original budgets, 64-check and literal frame/byte caps, cancellation/refusal/no-retry cleanup | Original child Wait/pipe/hook/resource joins, hostile inherited FDs/output/exec and uncertain native failures |
| M2-CRASH-001/002 | Terminal shared copies and shutdown roots on unknown cleanup | Process/server failure, independent complete state and durable provision/restart outcome |

Source checks never turn planned or unavailable native observations into passing
criteria. The root-installer native qualification, complete native catalog baseline and durable
operator/state integration remain separate requirements before usable commands.
