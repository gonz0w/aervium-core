# EDD — M2 first slice: durable identity and bootstrap

Status: Approved, 2026-10-10. [PRD](PRD.md), [TDD](TDD.md),
[research](../../program/M2-durable-identity-research.md), [review gate](README.md).
ADRs: [entry](../../adr/0002-m2-limited-entry.md),
[transactions](../../adr/0003-m2-durable-identity-transactions.md),
[custody](../../adr/0004-m2-local-key-custody.md).

Approved by maintainer merge of [Core PR #72](https://github.com/gonz0w/aervium-core/pull/72), 2026-10-10, revision `403b93d408699615ad6d2064ff3969324b7b2a6f`.

## Runtime boundary

Use a separate durable operator/runtime executable; do not switch `aervium-dev`
into durable mode. Its operator actions are provision, start/status, backup,
restore, rotate wrapping key and migrate. These are approved contracts, not
currently runnable commands or new HTTP APIs. Review the exact CLI/config
manifest before use. The
[admitted configuration/target v1 contract](config-target-contract-v1.md) defines the
bounded grammar, root-owned shared control/lock namespace, metadata-only target
inspection and session ownership guard. Core #85 admits isolated implementation;
native proof remains required before admission to a runnable product entrypoint.
The maintainer's 2026-10-21 source-sequencing approval permits only private #107
held-config/key composition and focused portable tests alongside #106 native
qualification; its acceptance dependency and all later command gates remain.
No real key access or new native execution is authorized. It does not replace the
account-row transaction contract or admit DDL/operator state writes.
The [2026-10-22 approved source architecture](database-worker-contract-v1.md) adds
fixed same-identity database workers for installer/postgres and writer/runtime,
with parent-retained custody and positive connection/process/pipe joins. It
authorizes no actual child/DB/native execution or command enablement.

One FreeBSD service owner runs one control-plane writer and a dedicated local
PostgreSQL database. Offline operator actions and the writer share an exclusive
environment file lock; database locking also guards authoritative state.
Use separate service/migration database roles, no runtime superuser/DDL rights,
and a private Unix socket with an explicit OS-user/database-role peer mapping.
Reject implicit network fallback, connection-string environment inheritance,
wrong database identity and unexpected authentication methods. This relies on
PostgreSQL's [local peer authentication](https://www.postgresql.org/docs/18/auth-peer.html);
verify the exact socket/peer behavior on the selected BSD build before adoption.

Separate loopback IAM/STS TLS listeners reuse the existing public contract.
Start binds no public listener until database identity/schema, key file,
all secret envelopes and time watermark pass admission. Health/readiness uses
the current redacted operator boundary. Dependency loss makes readiness false
and bounded requests fail closed; it cannot synthesize a new empty store.

## State authority and format admission

PostgreSQL is authoritative for environment/account identity, bootstrap user ID,
users, roles, trust bindings, policy text/parsed contract version, key metadata,
credential generations, sessions/expiry/token hashes, encrypted signing secrets,
encrypted TLS/cursor material, wrapping-key IDs, durable time watermark and
audit/export checkpoints. Names retain case-insensitive account uniqueness;
IDs are immutable and recreation cannot inherit an old trust binding.

The exact initial DDL and migration/config/envelope manifest must be reviewed
before provisioning. It must encode these constraints, ownership/foreign-key
rules, bounded lengths, format versions, stable ID generation and uniqueness.
No ORM, implicit schema migration or unreviewed persistent format is permitted.
The baseline PostgreSQL/pgx candidates and all transitive/native dependencies
need completed admission receipts before product integration.

## Transaction and authorization contract

Retain the ingress verifier's signing/transport checks, but treat its credential
lookup as provisional. Admit at most one state transaction per writer process;
waiting requests hold no database connection. All offline/stateful writers
also acquire the account anchor row with `FOR UPDATE` before reading authority.
At Read Committed, fetch the relevant rows only after obtaining that lock.
This deliberately serializes a small single-account lab instead of promising
multi-writer scalability. PostgreSQL's
[row-lock contract](https://www.postgresql.org/docs/18/explicit-locking.html)
supports the mechanism; Aervium must prove that every protected path uses it.

Inside the transaction reload the key/generation or session/token/expiry,
user/role immutable IDs, current policies/trust, quota counts and target state.
Perform authorization and validations against that state. Read-only requests
and GetCallerIdentity also revalidate authentication under this boundary.
Role-policy changes affect subsequent session requests; source-key deactivation
does not revoke independently issued role sessions. Role deletion/recreation
cannot revive sessions bound to the former immutable role ID.

Generate a proposed result only after admission. Identity mutation and its
redacted terminal audit record commit together. Request cancellation before
commit causes rollback; after commit starts, a broken connection or expired
deadline yields an unknown outcome unless independently reconciled. Only a
confirmed commit can return success/one-time credentials. Never return secrets
for a failed/uncertain commit or retry a public allocation automatically.

Do not retry a whole request on deadlock/serialization/connection errors.
Translate definite failures into the existing bounded error categories, with
private operator classification for unknown outcomes. Reads and explicit
reconciliation can retry within a fixed deadline; public CreateAccessKey and
AssumeRole have no invented idempotency token. An owner reconciles an unknown
allocation with authorized metadata reads and revokes/removes the orphan;
the original one-time secret cannot be reconstructed for delivery.

Maintain effective `fsync`, `full_page_writes` and synchronous local commit.
Check effective settings at admission; never disable flushes for tests/budgets.
Storage flush guarantees, PostgreSQL packages/config and filesystem failure
domains belong in the deployment receipt. Process-kill evidence does not prove
physical power-loss durability or HA.

## Key file and encrypted secrets

The maintainer selected **unattended restart from a local key file**. The file
contains only versioned random 256-bit wrapping keys and opaque key IDs; the
database names its active key ID. It is outside database storage, ordinary
backups and profile/export directories. Bound parsing to 16 KiB and 16 retained
key versions; reject duplicate fields/IDs, unsupported formats, malformed keys
and duplicated key material. Never derive a wrapping key from a login password.

Require a service-owner directory mode 0700 and regular key file mode 0600,
matching owner and no group/other access. Reject symlink traversal, unsafe
parent ownership, special files, path overlap with backup/database targets and
file substitution between inspection and descriptor read. Use descriptor-based
native checks and exclusive creation; do not rely on `stat` followed by a
separate unrestricted open. Key bytes are supplied through file descriptors,
not command arguments, ordinary environment variables or captured stdout.

Propose Go standard-library AES-256-GCM through
[NewGCMWithRandomNonce](https://pkg.go.dev/crypto/cipher@go1.27.2#NewGCMWithRandomNonce).
The standard wrapper supplies the nonce. Bind each envelope with canonical
versioned associated data: environment/account ID, secret purpose, immutable
record ID and wrapping-key ID. Copying ciphertext between records/environments
must reject; malformed/unknown envelopes never trigger a fallback plaintext
parser. The exact byte encoding and vectors require review before writes.
The [key-file/envelope v1 candidate](key-envelope-format-v1.md) and
[checked synthetic vectors](key-envelope-vectors-v1.json) supply this bounded
admission proposal; their crypto checks do not qualify native custody, typed
payloads, provisioning or the durable counter below.

The [typed payload v1 candidate](secret-payload-format-v1.md) proposes the exact
plaintext frame, raw signing-material conversion, canonical P-256 PKCS #8 and
pagination HMAC bodies for those five purposes. Maintainer merge admits isolated
codec implementation only. Expected envelope/row context must agree with the
decoded purpose; certificate matching/time and durable reservation integration
remain required before use. Initial DDL and the schema/version manifest retain
their separate admission under [Core #110](https://github.com/gonz0w/aervium-core/issues/110).

Set a conservative maximum of 2^24 encryption attempts per wrapping key,
below the documented 2^32-message bound. A durable reservation counter counts
attempts before encryption, including rollback/failed attempts. Reserve and
confirm a small counter transaction on a separate bounded connection before
sealing while the identity transaction holds account ownership; do not hold
the counter row in the outer transaction. At most one outer state transaction
and reserved counter/export connections fit the four-connection bound.

The [admitted reservation v1 contract](reservation-contract-v1.md) defines the exact
key-lifetime/count/confirmation/one-use boundaries, with a
[planned native fault matrix](reservation-test-design-v1.md). Maintainer merge of
[Core PR #200](https://github.com/gonz0w/aervium-core/pull/200), revision
`7f1f12826468cbb4a99cda89b187268e043e31ec`, admitted that bounded contract
under Core #199. No DDL, ledger or product Seal implementation is admitted;
initial schema/privileges and native runtime proof remain open.
Failure/exhaustion prevents sealing and mutation. Counter changes are permitted
bookkeeping, not partially committed identity state. Restores require a new
wrapping key before writes so a restored old counter is never reused for
further encryption under the old key. Test crash/counter ambiguity explicitly.

Key material exists in process memory during operation; Go cannot promise
complete zeroization. Reduce copies/lifetime, exclude secrets from dumps,
diagnostics and reports, and use base OS process/file isolation. Root or a
compromised writer can obtain plaintext; the local key file does not create
an independent host failure domain. Database-only backup disclosure lacks the
wrapping key, assuming the operator obeys the separate-custody contract.
Database write authority remains trusted for authorization metadata; encrypting
secrets does not authenticate every policy/trust row or protect against a
malicious database administrator. Read-only disclosure and write compromise
are distinct threat boundaries.

## Provision and normal restart

The [operator v1 amendment](operator-contract-v1.md) and its
[acceptance plan](operator-test-design-v1.md) refine this section. First-account
bootstrap is a finite task of the existing trusted offline root installer; normal
start/status remain non-root writer/runtime-peer actions. Runtime SQL privileges,
compiled installation SQL and migrator private-file exclusion remain unchanged.
The approved [fixed root-to-existing-postgres binding](installer-binding-v1.md)
derives one Unix/peer route and separately compares native socket/process/cluster/
auth-source and SQL identity metadata. Source comparison is not native custody;
actual original administrator binding requires native admission before use.
Key-file durability precedes positively committed immutable anchor/watermark/key
registration, which precedes the outer account-locked encrypted state transaction.
Only positive outer COMMIT permits exclusive one-time profile publication, and
confirmed original cleanup precedes redacted output. Registration-only state is
incomplete and preserved, never silently resumed/reset. The old writer-provision
assumption is superseded explicitly in config/local-identity contracts.

Provision only into explicitly empty/version-compatible owned targets with the
writer stopped and both locks held. Persist/fsync the key file before committing
encrypted bootstrap/TLS/cursor state; refuse pre-existing state or files rather
than overwrite them. A failed provision retains private recovery classification
and no running listener. An existing key file without committed state requires
explicit operator inspection/cleanup before another provisioning attempt.

Commit bootstrap authority exactly once. Write its one-time profile to an
exclusive owner-only file, fsync it and its parent, and report only the path.
Failure after database commit cannot silently mint a replacement authority or
claim that provisioning rolled back; the offline recovery workflow revokes
the undelivered key before issuing a replacement. No current M1 bundle is read.

Normal start reads the existing state/key file and retains identities, sessions,
expiry and endpoint CA/cursor trust. Stable IDs/generations do not reset.
Expired sessions never receive a fresh lifetime. Persist a nondecreasing UTC
decision watermark; observed clock movement below it fails admission instead
of reviving expired authority. Specify and test live-clock discontinuity checks
with the injected clock; operator correction cannot silently reset the watermark.
The [time-state v1 contract](time-state-contract-v1.md) and
[ADR-0005](../../adr/0005-m2-durable-time-admission.md) were admitted through
[Core PR #202](https://github.com/gonz0w/aervium-core/pull/202), revision
`696ce2dd2d666b1b1502e99b86f142387a6d063a`. Their exact UTC pairs and independent
confirmed decision floors retain [planned fault cases](time-state-test-design-v1.md);
no database/time runtime acceptance follows.
TLS renewal uses the existing CA until explicit renewal/recovery, not a new CA
on each process start. Reject expired/unusable TLS material with a clear private
operator remedy, without ignoring certificate verification.

## Durable audit and export

Reserve terminal audit capacity under the account lock before an API decision.
Commit redacted audit entries for authorized reads, rejections and mutations;
a rejection transaction contains no identity mutation. Fields follow M1's
allowlist plus stable event ID/sequence. Never include secrets, raw signatures,
tokens, policy text or SQL arguments. Attempts rejected before database admission
produce bounded owner-only diagnostics; they cannot claim a committed DB audit.
Preserve the existing attempt/result phases for successful mutations, committing
both with the state change; reserve capacity for the complete record set. The
durable audit schema and any added fields require separately versioned evidence,
not reinterpretation of the old developer reports.

An exporter writes/fsyncs owner-only file records, then checkpoints the database.
A crash between these steps can repeat the event; at-least-once copies are
deduplicated by stable ID. Export failure does not undo committed state or erase
the admitted database record. The 10,000-record/16-MiB unexported cap is checked
with exact bounded admission accounting. At capacity, fail further API admission
without identity mutation; exporter/status/offline recovery remain available.
Never use export backlog as an unbounded memory queue. Retention/compaction
requires explicit reviewed operator policy; no automatic evidence deletion.
DB audit is not tamper-proof against a privileged DB/host administrator.

## Backup, restore and key rotation

Backup stops the writer, holds the environment lock and captures a consistent
database dump plus environment/schema/source/key-ID manifest and checksums.
Authenticate the canonical manifest and dump digest with HMAC-SHA-256 using
a separate backup-manifest key derived by standard-library HKDF-SHA-256 from
the retained wrapping-key version, bound to the environment and format/purpose.
The [HKDF source](https://github.com/golang/go/blob/go1.27.2/src/crypto/hkdf/hkdf.go)
and [HMAC](https://pkg.go.dev/crypto/hmac@go1.27.2) are standard-library inputs;
review the exact encoding/domain and negative vectors before use.
An unauthenticated checksum supplied beside a dump is insufficient admission.
Inspect the complete backup artifact for secret exclusion. The key file and
one-time profiles are excluded; the operator retains required key versions
independently. Specify native `pg_dump`/restore tools, effective options and
privilege boundary in admission. Never execute an unreviewed dump as a superuser
merely because it is labelled a backup.

Restore uses a new, isolated empty target while the live target stays stopped
and unchanged. Verify manifest authentication/digests/format and source key
availability first;
reject wrong-environment/corrupt/incompatible input without replacing live state.
Generate/persist a new wrapping key, then restore and transactionally re-encrypt
retained secrets, deactivate every old non-bootstrap user access key, remove all
old bootstrap-user keys, delete sessions, replace CA/cursor material and issue
one fresh bootstrap key within the existing key quota. Preserve user/role IDs and
policy/trust state, except authority invalidations explicitly audited above.
Only switch the owned target after these transformations and verification.
Never resume listeners with untransformed old credentials. Restore is deliberate
authority reset, not transparent rollback or a way to recover one-time secrets.

Rotation requires stopped writer/locks. Atomically replace/fsync the key file
with the old and newly generated keys before a single database transaction
re-encrypts all retained secret records and changes the active wrapping-key ID.
A crash leaves either old or new committed state decryptable from the retained
ring. Verify a confirmed post-commit state before success. Do not remove old
keys automatically: retained backups may require them. Key-file replacement
failure before commit leaves DB state unchanged; uncertain commit requires
inspection, not blind replay. An interrupted rotation never starts with a
key version absent from the durable file.

## Migration, limits and validation

Offline migrations require compatible source/target manifests and a checked
pre-migration backup/key set. No automatic down migration or mixed-writer
version support. An old binary must reject an unknown schema/envelope before
listeners bind. Binary rollback is allowed only for a declared compatible
format; otherwise restore through the authority-reset workflow. Choose the
exact migration steps with the reviewed initial schema.

Use the [PRD](PRD.md) caps/deadlines and explicit contexts at every DB boundary.
Do not increase existing handlers/quotas or public API scope to hide a budget
miss. Carry source, toolchain, DB package/options, schema/envelope, key-ID-only
and fixture/report provenance into the [TDD](TDD.md) evidence. New persistence,
credential, module and workflow code stays in the full risk-sensitive lane;
batch expensive native/fuzz/client qualification at completed behavior slices.

## Bookkeeping physical admission candidate

The [bookkeeping schema v1 candidate](bookkeeping-schema-v1.md) proposes exact
context/history/counter/watermark relations, fixed function bodies, owners and
grants under Core #205. The proposed 4,096 immutable lifetime slots require
maintainer review and resource measurement; they do not change the 16-key ring
or 2^24 per-key attempt cap. Its [B01–B14 matrix](bookkeeping-schema-test-design-v1.md)
remains planned. Complete schema/version manifest, identity/audit and operator
privileges remain separate admission gates; no product SQL is authorized here.

## IAM/STS physical admission candidate

The [identity-state schema v1 candidate](identity-state-schema-v1.md) proposes seven
relations preserving immutable lifetime/generation, policy/trust, credential and
session/signing-secret semantics under Core #207. The proposed 65,536 committed
lifetime history bound requires review and resource measurement; live M1 quotas
remain unchanged. Generations use exact eight-byte unsigned BE storage with an
explicit committed-floor restart boundary, without a new independent allocation
transaction. The [I01–I16 matrix](identity-state-schema-test-design-v1.md) remains
planned. Bookkeeping subset admission is recorded in PR #206; full audit/export,
CA/leaf/cursor, manifest/role/operator and native/runtime gates remain open.

## Audit/export physical admission candidate

The [audit/export v1 candidate](audit-export-schema-v1.md), under Core #209,
refines M2-AUDIT-001/002 with two relations, canonical redacted JSONL, eight-byte
unsigned sequences, exact committed pending count/bytes and conservative private
pre-decision reservation. Bounded contiguous copies synchronize file and parent
before confirmed prefix checkpoint; duplicate/partial/unknown outcomes are explicit.
The [synthetic vectors](audit-record-vectors-v1.json) support byte proposal review;
[A01–A16](audit-export-schema-test-design-v1.md) remain planned. Full format/role/
creator/CA/cursor/operator admission and #112/#115 runtime qualification stay open.
Canonical runtime role spelling follows admitted configuration (`aervium_runtime`),
correcting earlier bookkeeping documentation without new privilege authority.

## Endpoint trust and cursor physical admission candidate

The [endpoint trust/cursor v1 candidate](endpoint-trust-schema-v1.md), under Core #211,
proposes four relations, exact public DER/key/issuer/purpose bindings, 4,096 retained
endpoint lifetimes and bounded offline staging. Proposed local CA/leaf durations
are 365/30 fixed days with half-open endpoint admission and no runtime renewal.
Normal restart/rotation retains cursor/trust meaning; restore explicitly replaces
all three keys and trust. Cross-secret-ID uniqueness and complete sets require
locked admission beyond SQL constraints. [E01–E18](endpoint-trust-schema-test-design-v1.md)
remain planned; full manifest/operator/audit-renewal/private/native/public gates
remain open. No existing M1 developer TLS/marker behavior changes.

## Initial catalog, creator, role and version refinement

The [manifest candidate](schema-manifest-v1.md) and
[source inventory](schema-source-inventory-v1.json), under Core #213/#110,
consolidate five schemas/eighteen tables/two functions/two explicit indexes,
propose immutable installation metadata, actual-creator/default privileges and
exact runtime/offline rights. The trusted installer is separate from ordinary
migrator DML; no login owner membership or implicit upgrade is admitted.
A reviewed native catalog/ACL baseline and compiled exact SQL remain required
before first use. Design/source hashes do not qualify installed semantics or
full private/operator/public/resource acceptance.

## Symbolic catalog comparison proposal

The [projection contract](catalog-projection-contract-v1.md), under Core #217/#110,
refines complete symbolic catalog collection/comparison before startup use. It
distinguishes generated identities, exact stored/deparsed semantics, raw/effective
ACLs and actual peer visibility from trusted installer authentication proof.
The [focused Test Design](catalog-projection-test-design-v1.md) is planned. Native
query/profile/count/byte bounds must be independently qualified and reviewed;
a null/incomplete baseline cannot authorize runtime. Product snapshot/lock/lifetime
integration remains #112 after target/ownership/installer admission.

The proposed [protected-role collection slice](catalog-role-slice-v1.md), under
Core #221/#110, fixes the first disposable query/mapping boundary and zero-row
membership/settings policy. Its [focused Test Design](catalog-role-slice-test-design-v1.md)
requires actual peer/two-install/native-bound evidence after implementation.
The partial artifact cannot replace the complete projection or authenticate
password/HBA/ident custody; no runtime startup authority is added.

## Portable operator protocol boundary

The [operator byte/model batch](../../testing/M2-operator-protocol.md) implements
request/config binding, strict one-time-profile/result encodings and detached
bootstrap-state classification under the admitted operator contract. It reuses
durableconfig/secretformat, supplies no owner/operation callback or actual COMMIT
proof, and registers no command. Classification/serialization cannot replace the
required installer binding or native custody/SQL/crypto/profile/runtime gates.

The [original-root installer source refinement](installer-admission-source-v1.md)
separately composes original root/config/target/environment-lock custody and
specifies bounded current-cluster collector inputs. The writer still refuses root;
complete native cluster/auth/worker and durable state/command admission remain open.

The [native installer collector and worker source](installer-native-collector-v1.md)
adds concrete retained-source and original kernel process checks, protocol2
installer native binding, shared cleanup and frozen dependency budgets. Pure
source/composition checks and cross-builds supply no native or durable acceptance.

## Durable control transaction source continuation

The [fixed registration/time/reservation and restart control adapter](durable-control-transactions-v1.md)
implements concrete SQL from the adopted schema and ordering contracts. It adds
no persistent format or trust choice. Its source-only continuation does not admit
actual DML, key creation, worker execution or commands. The dedicated advisory
guard remains separate; detached control metadata cannot provide live time,
Seal authority, full state hydration or readiness. Native catalog acceptance
remains null and activation refuses.

The [bounded restart source composition](durable-restart-composition-v1.md) connects fixed transaction-worker routing with complete locked state/audit/endpoint hydration. Its protocol3 framing is validated before driver prefetch; detached results grant no parent key/time/custody authority. Null native acceptance and command refusal remain. Steady service ownership is adopted by the later source-only amendment below; native acceptance remains open.

The [finite atomic first-account source](fresh-provision-source-v1.md) connects original-registration-bound staged creation and complete locked readback to the fixed worker. All parent crypto/publication, native acceptance and parent producer/API composition gates remain explicit.

The [approved sustained owner/root-installer source amendment](service-installer-source-v1.md)
retains the original worker and three connections across bounded operation epochs,
and adds the narrow original-root18lookup identity route plus exclusive key/profile
file mechanism. The original-root fresh producer and durable API/command caller
remain functional gaps; no detached state/boolean can supply positive COMMIT or
activation authority. Native catalog acceptance stays null and commands refuse.

The later [fixed original-root producer continuation](fixed-provision-producer-source-v1.md) implements the
previously missing generation/guarded-Seal/SQL-commit/profile caller, with a
same-attempt pre-key empty-store inspection and unchanged finite bounds. Earlier
checkpoint limitations remain historical evidence. Native activation, full API
coverage and genuine provision/start/restart acceptance are not supplied by source.

The [durable IAM/export source continuation](durable-iam-source-v1.md) connects the existing approved action set, current locked authorization, one-time credential creation, atomic identity/audit transactions and bounded fourth-connection export. It introduces no new schema/trust direction and leaves native activation false and operational qualification unrun.

## Catalog discovery source continuation

The [selected catalog composition](catalog-selected-projection-source-v1.md)
connects fixed scope discovery, both bookkeeping functions and all18 ordinary
tables/156 ordered columns in one original prepared session and five-second
attempt. This implements part of the admitted ten-family collector, without
changing installed authority. Remaining family mappings, bounded worker transport
and C13 protected-use composition remain product source work; native profile,
visibility and resource admission remain separately required.


## Complete installed catalog source continuation

The [complete catalog/installed composition](catalog-installed-composition-source-v1.md)
connects remaining structure/type/privilege families, bounded fixed response
profiles and C13 original-lock/snapshot/fresh-pre-use ordering. Its
[focused source checks](../../testing/M2-catalog-installed-source.md) use invented
public metadata and intercepted links, not SQL/native evidence. The original
five-second RR span and all native/activation/publication gates remain intact.
The separate root installation entry is a read-only proposal, not adopted design.
