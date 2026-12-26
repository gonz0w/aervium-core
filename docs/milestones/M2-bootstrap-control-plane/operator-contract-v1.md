# M2 provisioning and runtime operator contract v1

Status: design amendment proposal, 2026-10-20. The maintainer approved extending
first-account bootstrap through the existing trusted offline installer, keeping
runtime SQL privileges unchanged. Merge admits this exact contract; it supplies
no installed administrator binding, credentials, native result or runnable command.
Refs [Core #111](https://github.com/gonz0w/aervium-core/issues/111),
[#110](https://github.com/gonz0w/aervium-core/issues/110) and
[#113](https://github.com/gonz0w/aervium-core/issues/113).
Parents: [PRD](PRD.md), [EDD](EDD.md), [TDD](TDD.md),
[config/targets](config-target-contract-v1.md), [local identity](local-identity-contract-v1.md),
[schema manifest](schema-manifest-v1.md), [reservation](reservation-contract-v1.md)
and [endpoint trust](endpoint-trust-schema-v1.md).

## Selected action and authority

This contract covers provisioning, startup and status. The separate
[installation contract](schema-install-source-v1.md) defines the explicit
`install` action, its `installed` result and its failure records. Installation
creates the schema without provisioning an account or delivering a profile.
None of the three actions below implicitly installs the schema.

For these actions the command syntax is
`aervium-ctl <provision|start|status> --config <absolute-config-file>`.
Exactly three arguments follow the executable (four argv entries including it). Reject abbreviations, `--config=`,
reordered/duplicate flags, other positional arguments and unknown actions before
opening anything. The config path uses the admitted ASCII path grammar, at most
1,023 bytes, and must equal the parsed control directory's `config-v1.json`.
Reuse the existing bounded config parser and reject every case-sensitive `PG`
environment name; no discovery, environment expansion or alternate schema is added.
No import, initialize-if-empty, repair, reset, retry, role, DSN, force, secret,
profile-path, listener, timeout, backup or migration override is accepted.

| Action | Fixed OS/SQL authority | Lifetime and effect |
| --- | --- | --- |
| provision | Existing trusted offline root installer, with independently admitted installation-administrator DB binding | Finite first-account bootstrap under stopped-writer exclusive ownership. It never starts a listener. |
| start | Admitted non-root writer and fixed `aervium_runtime` peer | Foreground normal startup of existing complete compatible state; no bootstrap/DDL/renewal/import fallback. |
| status | Same non-root writer/runtime peer | Finite, nonblocking ownership attempt and read-only complete compatibility observation; no creation, watermark advancement, secret delivery or listener. |

This explicitly supersedes the earlier writer-UID `provision` assumption. Root
is already trusted for installation and can obtain writer-private material; this
finite extension does not confer that access on `aervium_migrator`. Writer,
migrator, postgres and installed groups retain their existing exact inventory.
Start/status still require the admitted non-root credential/taint checks and
original live owner. Root provisioning requires real/effective/saved UID 0 and
untainted original installer entry, independently qualified custody and original
locks; it cannot masquerade as the existing non-root identity owner. No changing
UID/GID, setuid wrapper, role-selecting flag or online root service. The
[2026-10-22 same-identity database worker amendment](database-worker-contract-v1.md)
permits only fixed database children under each original parent identity; parents
retain keys/locks and all existing native acceptance gates. Other child handoffs
remain excluded.

The approved [fixed installer binding](installer-binding-v1.md) maps literal OS
root to existing literal SQL administrator `postgres`, outside the four application
roles, through one selected-database peer map and independent original socket/
process/cluster/config verification. Source comparisons do not install that map;
native binding must be qualified before provision can be registered. No login,
password, administrator config member, role membership, runtime INSERT grant or
SECURITY DEFINER provisioner is added. A supplied
DSN/session/success boolean is not that native authority. The writer's pgx
constructor must never accept an administrator override. All current compiled
SQL, grants, installation/source inventory and prior receipts remain unchanged.

## Common admission and bounds

Retain original config/target descriptors, exact local FS/ACL/identity/separation
checks, one existing read-only environment lock FD and one explicit DB session
guard. Acquire nonblocking in that order; no polling, reconnect/reacquire, lock
replacement or saved-PID signal. Revalidate before every use and after expected
entry metadata changes. The installer holds the same locks as cooperating writer
and migrator operations. Arbitrary root/DB administrator writes remain trusted;
these locks do not fence a malicious administrator or another database.

Refuse incompatible/missing installation, unknown application objects, extra or
missing source/catalog/ACL/version fields and unqualified native catalog baseline.
The all-v1 descriptor with `native_catalog_baseline: null` remains a refusal,
not a portable substitute. No `CREATE`, `REVOKE`, migration or empty-store repair
is hidden in first-account provision or normal start/status.

Use one original 60-second admission/action deadline after dependencies are ready
for provision/start, and five seconds for finite status. Each dependency/SQL
attempt is capped at the existing five seconds and the remaining original budget.
There is no renewed per-row/per-phase budget or automatic dependency retry.
At most four connections total: session guard, outer state transaction, shared
sequential registration/time/reservation connection and optional exporter. First
provision has no exporter, nested administrator connection or external utility.
Every connection, worker and private operation is owned and joined before its
original resource is released. Cancellation revokes admission but does not prove
rollback, native syscall interruption or child exit. If cleanup is unconfirmed,
retain ownership through controlled process shutdown; do not release locks,
return a success or retry. No new cleanup timeout or process manager is invented.

## First-account bootstrap: durable stage order

Only an exact known empty application store and absent key/profile leaves qualify.
Existing directories and installation/lock objects are required; even an empty
existing key/profile file refuses. An anchor, watermark, lifetime, attempt row,
account/live state, audit/export or endpoint row is existing state. Never infer
freshness from a missing profile, missing live user or an empty query subset.
Before any effect, bind the explicit account, environment, native storage/cluster,
complete catalog and all held targets; preallocate/check finite quotas and bounds.

1. Create fresh wrapping material/ID in memory only under the future admitted
   installer owner. Exclusively create the selected key leaf relative to retained
   parent, establish writer UID/private GID, single-link 0600/accepted ACL, write
   canonical key-ring bytes, confirm full write/file fsync/close/parent fsync and
   original revalidation. Never change private directory ownership or grant migrator
   access. No registration, Seal or profile may precede this confirmed key custody.
2. On the shared sequential connection, insert the one account anchor, initial
   decision watermark, fresh key lifetime and zero attempt row in one registration
   transaction, inserting the anchor before its immediate-FK children; positively
   confirm COMMIT and cleanup **before** beginning the outer
   state transaction. Initial watermark is the exact validated current UTC sample from the original
   admitted clock owner; zero is an ordinary timestamp, not an absent-state sentinel.
   Subsequent private time use independently confirms the nondecreasing floor
   with the admitted function before time-dependent decisions.
   This commits bookkeeping only, no live account/credential or active-key pointer.
   The existing reservation contract requires this stage so another connection can
   see the lifetime without waiting on an uncommitted FK/account lock.
3. Begin the one outer transaction, acquire original account `FOR UPDATE`, reload
   and validate exact registered context/completeness. Generate fresh bootstrap
   identity/key and endpoint CA/leaf/cursor material, never imported M1 data. Confirm
   decision time and a distinct original reservation before **each** Seal, using
   the shared connection/functions and original attempt limits. A reservation
   survives outer rollback; raw ordinals/copies/decoded rows grant no permission.
   Create immutable histories, allocation floor, account/credential/envelopes,
   three endpoint lifetimes, CA then leaf certificates, endpoint secrets/active
   state and redacted audit/export initial state in this single outer transaction.
   Preserve exact FK/registry/trust/quota/audit rules and typed-purpose bindings.
4. Positively confirm outer COMMIT, not merely a successful statement or returned
   row. Unknown acknowledgement, failed cleanup, canceled/invalid owner or partial
   state is recovery-required. No rollback assertion, query-based secret replay,
   replacement key, second transaction to finish a partial bootstrap or listener.
5. Only after positive state confirmation, exclusively create
   `profile_dir/bootstrap-v1.json`, establish writer private ownership/0600/accepted
   ACL before writing, write the exact complete profile below, confirm file fsync,
   close, parent fsync and held binding. No temporary rename/overwrite/replacement
   path. Every partial artifact is preserved and never silently reused or deleted.
6. Stop/join active work and confirm DB resource release, then environment lock
   release last, before any stdout/stderr delivery. Only this completed original
   attempt may report the validated profile path. An output error after commit is
   an undelivered result, not permission to repeat bootstrap or disclose it again.

Once step 1 is entered, uncertain/failed state is sticky recovery-required even
if a provider later reports success. An original attempt cannot be copied, run
concurrently, resumed or retried. A fresh process must refuse retained effects,
including registration-only state. No recovery/reset command is admitted here.
Explicit future recovery first reconciles actual committed state, revokes any
undelivered credential and applies a separately reviewed replacement within
existing lifetime/key/audit bounds. Preserve every counter, watermark, lifetime
and failed artifact; missing profile never authorizes a new account/CA/reset.

## One-time profile, separate from diagnostic output

The profile is compact UTF-8 JSON in this exact member order and one final LF,
maximum 16,384 bytes. No optional members, duplicate decoded names, nested values,
trailing document, BOM, invalid UTF-8 or unknown version is accepted:

| Member | Exact value/grammar |
| --- | --- |
| format | `aervium-bootstrap-profile` |
| version | integer 1 |
| environment_id | 32 lowercase hexadecimal characters for original nonzero 16-byte environment |
| account | original 12 ASCII digits |
| region | `us-east-1` |
| iam_endpoint | `https://127.0.0.1:` plus canonical decimal configured IAM port |
| sts_endpoint | same literal host/scheme and distinct configured STS port |
| ca_der | canonical padded standard base64 of the validated public CA DER, 1–8,192 decoded bytes |
| access_key_id | original fresh `AKIA` plus 16 characters from the admitted uppercase base32 alphabet `A-Z2-7` |
| secret_access_key | canonical standard base64 of the original 30-byte signing secret, exactly 40 characters |

Only public CA certificate, bootstrap client signing secret and nonsecret binding
metadata are included. No CA/leaf private key, wrapping material, cursor secret,
DB identity/path, session token, arbitrary URL or configurable transport option.
The profile serializer checks shape only; actual CA chain/private matching/time,
key registry/secret/envelope and exact account/environment/config binding remain
owned producer requirements before publication. A parsed profile is never an
installation/commit/ownership receipt. M1 `credentials.json` schema remains
unchanged and is never imported; later clients must explicitly implement this
new profile and validate protected custody and public CA before use.

## Normal startup, status and redacted results

Start only from a complete installed and provisioned compatible state with the
original writer owner/key/locks, peer/storage provenance, canonical envelopes,
time and exact native catalog baseline. Preserve stable identity/session/expiry,
CA/cursor and allocation/counter history. It never allocates a bootstrap key,
recreates a deleted original bootstrap user or repairs its immutable lifetime
binding. An absent original live bootstrap row is not by itself an error if
complete retained history and current state permit its prior authorized deletion;
a same-name new user has another ID and inherits no bootstrap identity.
Recovery/replacement remains a separate offline design, not normal restart.

Admit no listener/private use until all actual runtime ownership/state/time/TLS,
audit and resource gates pass. Existing M1 developer startup remains independent.
Foreground start emits no output while holding service ownership. First
cancellation/SIGINT/SIGTERM latches shutdown once: readiness false, stop admission,
join current operations/listeners/exporter, confirm DB guards/connections released,
and release the environment lock last. Later signals cannot restart cleanup or
renew its original limits. Failed/unconfirmed joins stay shutdown-required and
retain resources; no apparent process absence or output failure proves cleanup.

Status takes both locks nonblocking; busy is not healthy, ready, running or stopped.
If admitted, it observes the same complete compatibility/custody boundary without
advancing time, mutation, secret/profile recovery, public API requests or process
signaling. It reports only `compatible`; this is an observation while held, not
future readiness or a live authority token. Unsafe/incomplete state refuses.

All diagnostic results are privately staged and all owned cleanup is confirmed
before output. Successful finite output is compact UTF-8 JSON, maximum 4,096 bytes
including one LF, with exact ordered members `format` (`aervium-operator-result`),
integer `version` (1), `action` and `state`; provision alone additionally has
`profile_path` equal to the derived fixed validated path. Provision state is
`provisioned`, status `compatible`, and confirmed foreground shutdown `stopped`.
No other action/state pairing or output before foreground shutdown is allowed.
No secret, raw error/SQL, config contents, DB account, host inventory or arbitrary
path appears; only successful provision may disclose that exact profile path.

Exit 0 requires the complete action, confirmed cleanup and output delivery.
Exit 2 is definite refusal before the first state-changing entry: exactly one
fixed stderr line, `invalid-input`, `not-authorized`, `busy`, `incompatible` or
`unavailable`. Exit 3 is exactly `recovery-required` for entered effect uncertainty,
retained incomplete/unknown state or unconfirmed cleanup. No structured success
accompanies either failure. The byte cap is not a wall-time guarantee for an
arbitrary output sink. Output is called only after cleanup; blocked output cannot
hold/recreate authority, run an unowned writer or authorize replay.

## Portable delivery and remaining gates

After this design is reviewed, implement one coherent portable protocol batch:
exact request/config binding, profile/result encodings and bounded classification
of detached installation/bootstrap observations. Reuse durableconfig and admitted
byte/secret/time shapes. Independent literal vectors cover the whole byte outcome,
including empty installed, key-only, registered-only, incomplete, committed and
unknown/delivery-failed snapshots. Classifications and encoded observations are
metadata, never permission to create, Seal, COMMIT, publish or start a listener.
No supplied success flag, ordinal, parsed profile or exported callback can supply
native authority. The future real operator must independently establish every
owned stage above; byte validation cannot confirm a physical COMMIT or cleanup.
No file creation, SQL connection, native credential/custody provider, random
credential generator, listener or runnable `aervium-ctl` is registered by that
portable batch. Do not add another generic process/campaign infrastructure.

The [operator Test Design](operator-test-design-v1.md) names portable and native
families and their limits. Before real provision/start/status, admit and qualify
the fixed installed administrator binding, root/non-root custody, full catalog,
real SQL/crypto/reservation/time/profile/cleanup/crash integration on the admitted
FreeBSD durable target. Preserve OpenBSD developer compatibility separately; this
amendment adds no OpenBSD durable deployment profile.
Client profile interoperability, recovery/revocation, backup/restore/rotation and
full M2 acceptance remain open. Rollback preserves files/DB/history; an older
binary refuses unknown profile/version/state rather than changing or importing it.

## Approved sustained-service and root-observation source amendment

The [2026-10-22 source amendment](service-installer-source-v1.md) retains the
same original writer worker, keys and locks across startup, bounded joined
operations and one bounded shutdown. It narrowly permits the original root
installer's existing fixed18 read-only identity observations before publication.
Finite provision/status bounds and all native/activation/operational gates stay
mandatory. This approval grants no live helper, worker, key or database execution.

The later [fixed original-root producer continuation](fixed-provision-producer-source-v1.md) implements the
previously missing generation/guarded-Seal/SQL-commit/profile caller, with a
same-attempt pre-key empty-store inspection and unchanged finite bounds. Earlier
checkpoint limitations remain historical evidence. Native activation, full API
coverage and genuine provision/start/restart acceptance are not supplied by source.

## Connected command source continuation

The [runtime source](durable-runtime-read-source-v1.md) now connects the adopted
`aervium-ctl` provision, start and status dispatch, all behind the unchanged false
native activation gate. Status uses one original five-second read-only observation
through confirmed cleanup: full stored hydration, held wrapping-ID availability,
clock floor, current public certificate validity and continuously revalidated
protected canonical profile/config/environment/CA binding. It neither advances
time nor decrypts signing secrets, and does not require a legitimately deleted
bootstrap credential to remain live. Start retains original custody through
current-state STS identity/audit transactions and one bounded shutdown. IAM and
export reconciliation are unfinished; full readiness remains unavailable.

The [later IAM/export source continuation](durable-iam-source-v1.md) supplies the previously missing IAM/mutation/export source path. Existing native activation stays false; source-level readiness routing is conditional on genuine native admission and positively joined startup/export/listeners. No pure fixture enables a command or establishes actual provision/restart readiness.
