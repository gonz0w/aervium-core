# M2 durable IAM/STS state schema — v1 candidate

Status: Admitted through [Core PR #208](https://github.com/gonz0w/aervium-core/pull/208),
merge `d40ec9fd091c1177a99cf12eb1d685fb496a9229`, 2026-10-12. Owner @gonz0w.
Review: [Core #207](https://github.com/gonz0w/aervium-core/issues/207), bounded child of [Core #110](https://github.com/gonz0w/aervium-core/issues/110).
Requirements: M2-STATE-001/002, M2-AUTH-001/002/003, M2-PAYLOAD-002,
M2-KEY-001/003, M2-AUDIT-001, M2-TIME-001, M2-CRASH-001/002,
M2-RESTORE-002, M2-ROTATE-001, M2-UPGRADE-002 and M2-OPS-001/002.
Authority: approved [PRD](PRD.md), [EDD](EDD.md), [TDD](TDD.md),
[M1 operation contract](../M1-compatibility-identity/operation-scope.md), admitted
[bookkeeping schema](bookkeeping-schema-v1.md), [time](time-state-contract-v1.md),
[envelope](key-envelope-format-v1.md) and [payload](secret-payload-format-v1.md).

This proposes seven identity relations, in addition to the admitted four
bookkeeping relations. It is a review document, not executable migration or
installed SQL. Merge admits this bounded design only. Complete versioned audit/
export, CA/leaf/cursor storage and certificate lifecycle, format/creator/role
manifest and operator contracts still require admission under #110/#112 before
product writes. Contract v1 does not assign a database schema version. No pgx,
listener, runtime API or persistent state implementation is added here.

## Immutable lifetimes and full-range generations

Separate an immutable committed lifetime registry from its live object. Deleting
an object removes live rows/secret ciphertext, not its registry entry. Each
registry entry fixes context, kind, public ID, generation and (for credentials)
opaque secret-record ID; user/role entries also retain their original ARN for
trust verification. This makes committed public/secret IDs unreusable, even after
name recreation, credential deletion, expiration or restart. IDs never derive
cryptographic material. Credentials continue using OS randomness and admitted
payloads; IAM/STS IDs retain the generated AKIA/ASIA forms, users/roles AIDA/AROA.
For user/role IDs, verify that the generated suffix carries the same eight-byte
generation prefix; credential IDs remain independently random. No developer
credentials or arbitrary external IDs are imported.

Use exactly **eight unsigned big-endian bytes** for the existing uint64 allocation
floor/generations. Zero is allowed only as a pre-allocation floor, never an object
generation. This preserves the full 0–18,446,744,073,709,551,615 range without
signed-bigint overflow, float conversion or numeric rounding. Driver codecs must
require exactly eight bytes and use checked uint64 arithmetic. A detached scalar
is not authority. The locked account state retains a floor at least as large as
every committed registry generation, including retired entries. Propose no SQL
sequence, MAX+1 allocation, narrowing to int64 or new independently committed
allocation transaction.

Under the existing in-process slot/account-anchor lock, allocate strictly above
the durable floor and this live process's greatest attempted generation; use the
current stable-ID sequence/random construction for user/role IDs. Proposed IDs
must pass registry uniqueness before use. Publish the new registry/live state and
advanced floor only in the same confirmed identity/audit transaction. Live-process
gaps from failed allocations are retained; restart resumes from the committed
floor. A generation used only in a definitely rolled-back proposal may therefore
be attempted again after restart: no committed lifetime, ingress credential or
one-time secret was exposed for that proposal. Committed generations/IDs cannot
be reused. Do not describe this as durable reservation of every abandoned private
allocation. A rejected allocation exposes no newly proposed ID through committed result/
audit/export; rejection evidence names an existing target or fixed operation
metadata. The later audit format must preserve that boundary, without recording
an abandoned proposal as committed identity. Unknown outer COMMIT stops the old
operation; fresh admission reloads
actual state/floor without replay or secret delivery.

Propose **65,536 immutable object-lifetime slots per installed account**, across
all four kinds and retired/live entries. This is a new bounded local storage
admission decision requiring maintainer review, distinct from M1's live quotas
and the 4,096 wrapping-key history. Select an unused slot under serialized account
ownership; do not recycle, prune or renumber committed history. Exhaustion rejects
allocation before random/Seal/result work with the existing bounded private
storage-admission classification, not a new AWS quota/parameter. It adds no public
AWS-equivalence claim. Stream bounded history admission instead of loading all
history as an unbounded Go map; measure worst-case storage/RSS/startup budgets.

## Candidate lifetime/account relations

Use private schema `aervium_identity`, owned by `aervium_storage_owner` from the
bookkeeping design. Tables use immediate NO ACTION FKs, no cascades, triggers,
rules, RLS, generated expressions, extensions or automatic defaults. Install and
inspect them only through a later reviewed complete migration transaction, with
trusted search path and UTF8 database encoding. Binary context FKs use the admitted
anchor. All text comparisons below use deterministic `"C"` collation; only ASCII
names/IDs are case-folded. PostgreSQL documents [binary bytes](https://www.postgresql.org/docs/18/datatype-binary.html),
[collations](https://www.postgresql.org/docs/18/collation.html) and
[FK/unique constraints](https://www.postgresql.org/docs/18/ddl-constraints.html).
Those sources explain storage mechanisms, not Aervium runtime correctness.

```sql
CREATE TABLE aervium_identity.object_lifetime (
    environment_id bytea NOT NULL,
    account_id bytea NOT NULL,
    public_id text COLLATE "C" NOT NULL,
    kind smallint NOT NULL CHECK (kind BETWEEN 1 AND 4),
    history_slot integer NOT NULL CHECK (history_slot BETWEEN 1 AND 65536),
    generation bytea NOT NULL CHECK (
        octet_length(generation) = 8 AND generation <> decode(repeat('00', 8), 'hex')),
    secret_record_id bytea,
    original_arn text COLLATE "C",
    CHECK ((kind = 1 AND public_id ~ '^AIDA[A-Z2-7]{17}$') OR
           (kind = 2 AND public_id ~ '^AROA[A-Z2-7]{17}$') OR
           (kind = 3 AND public_id ~ '^AKIA[A-Z2-7]{16}$') OR
           (kind = 4 AND public_id ~ '^ASIA[A-Z2-7]{16}$')),
    CHECK ((kind IN (1, 2) AND secret_record_id IS NULL AND original_arn IS NOT NULL
            AND octet_length(original_arn) BETWEEN 1 AND 2048) OR
           (kind IN (3, 4) AND original_arn IS NULL AND secret_record_id IS NOT NULL
            AND octet_length(secret_record_id) = 16
            AND secret_record_id <> decode(repeat('00', 16), 'hex'))),
    PRIMARY KEY (environment_id, account_id, public_id),
    UNIQUE (environment_id, account_id, public_id, kind),
    UNIQUE (environment_id, account_id, public_id, kind, original_arn),
    UNIQUE (environment_id, account_id, public_id, kind, secret_record_id),
    UNIQUE (environment_id, account_id, secret_record_id),
    UNIQUE (environment_id, account_id, generation),
    UNIQUE (environment_id, account_id, history_slot),
    FOREIGN KEY (environment_id, account_id)
        REFERENCES aervium_bookkeeping.account_anchor (environment_id, account_id)
        ON UPDATE NO ACTION ON DELETE NO ACTION
);

CREATE TABLE aervium_identity.account_state (
    environment_id bytea NOT NULL,
    account_id bytea NOT NULL,
    bootstrap_user_id text COLLATE "C" NOT NULL,
    bootstrap_kind smallint NOT NULL CHECK (bootstrap_kind = 1),
    active_wrapping_key_id bytea NOT NULL,
    allocation_floor bytea NOT NULL CHECK (octet_length(allocation_floor) = 8),
    PRIMARY KEY (environment_id, account_id),
    FOREIGN KEY (environment_id, account_id)
        REFERENCES aervium_bookkeeping.account_anchor (environment_id, account_id)
        ON UPDATE NO ACTION ON DELETE NO ACTION,
    FOREIGN KEY (environment_id, account_id, bootstrap_user_id, bootstrap_kind)
        REFERENCES aervium_identity.object_lifetime
            (environment_id, account_id, public_id, kind)
        ON UPDATE NO ACTION ON DELETE NO ACTION,
    FOREIGN KEY (environment_id, account_id, active_wrapping_key_id)
        REFERENCES aervium_bookkeeping.wrapping_key_lifetime
            (environment_id, account_id, wrapping_key_id)
        ON UPDATE NO ACTION ON DELETE NO ACTION
);
```

Kind 1 is user, 2 role, 3 IAM credential and 4 STS credential. No unrecognized
kind is accepted or reserved as a fallback. Registry entries contain no secret,
token, policy text, ciphertext or source-key/session linkage. Secrets use fresh
nonzero independent 16-byte IDs from the admitted envelope contract. The later
CA/leaf/cursor schema must enforce uniqueness across its secret registry and these
credential record IDs before integration; this subset alone cannot prove that
cross-class property. Rotation keeps existing credential record IDs; replacement
credentials receive new lifetime/public/secret IDs.

`bootstrap_user_id` records original provisioned identity, referencing retained
history so supported deletion does not become an implicit resurrection at startup.
No runtime INSERT/UPDATE can change that binding. The later restore/provision
operator contract must address an absent/replaced bootstrap live row explicitly;
normal restart never recreates it. Active wrapping-key selection changes only
under reviewed offline rotation/restore, after committed new-key registration.
Never update the anchor/catalog identities to activate a key.

## Candidate live principal and policy relations

One live principal table holds users and roles with their distinct name namespaces.
The name is 1–64 ASCII bytes for stored created objects. Existing non-CreateUser
UserName inputs still admit up to 128 before normal target lookup; the storage
bound does not alter those ten other request validators. Display case survives;
account/kind plus ASCII lower-case uniqueness rejects case-only duplicates.
Paths preserve the existing 1–512-byte printable-ASCII leading/trailing slash
contract. ARNs are derived from context/path/name and compared to the immutable
registry ARN, never copied from an untrusted request as ownership proof.

```sql
CREATE TABLE aervium_identity.live_principal (
    environment_id bytea NOT NULL,
    account_id bytea NOT NULL,
    public_id text COLLATE "C" NOT NULL,
    kind smallint NOT NULL CHECK (kind IN (1, 2)),
    live_slot smallint NOT NULL CHECK (live_slot BETWEEN 1 AND 100),
    name text COLLATE "C" NOT NULL CHECK (
        octet_length(name) BETWEEN 1 AND 64 AND name ~ '^[A-Za-z0-9_+=,.@-]+$'),
    path text COLLATE "C" NOT NULL CHECK (
        octet_length(path) BETWEEN 1 AND 512 AND path ~ '^(/|/[!-~]*/)$'),
    created_seconds bigint NOT NULL CHECK (created_seconds BETWEEN 0 AND 253402300799),
    created_nanoseconds integer NOT NULL CHECK (created_nanoseconds BETWEEN 0 AND 999999999),
    description text,
    max_session_seconds integer,
    trust_document bytea,
    trust_size integer,
    policy_contract smallint,
    binding_contract smallint,
    CHECK (description IS NULL OR
        (char_length(description) <= 1000 AND octet_length(description) <= 2000)),
    CHECK ((kind = 1 AND description IS NULL AND max_session_seconds IS NULL
            AND trust_document IS NULL AND trust_size IS NULL
            AND policy_contract IS NULL AND binding_contract IS NULL) OR
           (kind = 2 AND max_session_seconds IS NOT NULL
            AND max_session_seconds BETWEEN 3600 AND 43200
            AND trust_document IS NOT NULL AND octet_length(trust_document) BETWEEN 1 AND 262144
            AND trust_size IS NOT NULL AND trust_size BETWEEN 1 AND 2048
            AND policy_contract IS NOT NULL AND policy_contract = 1
            AND binding_contract IS NOT NULL AND binding_contract = 1)),
    PRIMARY KEY (environment_id, account_id, public_id),
    UNIQUE (environment_id, account_id, public_id, kind),
    UNIQUE (environment_id, account_id, kind, live_slot),
    FOREIGN KEY (environment_id, account_id, public_id, kind)
        REFERENCES aervium_identity.object_lifetime (environment_id, account_id, public_id, kind)
        ON UPDATE NO ACTION ON DELETE NO ACTION
);
CREATE UNIQUE INDEX live_principal_name
    ON aervium_identity.live_principal (environment_id, account_id, kind, lower(name));

CREATE TABLE aervium_identity.inline_policy (
    environment_id bytea NOT NULL,
    account_id bytea NOT NULL,
    owner_id text COLLATE "C" NOT NULL,
    owner_kind smallint NOT NULL CHECK (owner_kind IN (1, 2)),
    policy_name text COLLATE "C" NOT NULL CHECK (
        octet_length(policy_name) BETWEEN 1 AND 128 AND policy_name ~ '^[A-Za-z0-9_+=,.@-]+$'),
    policy_slot smallint NOT NULL CHECK (policy_slot BETWEEN 1 AND 10),
    document bytea NOT NULL CHECK (octet_length(document) BETWEEN 1 AND 262144),
    semantic_size integer NOT NULL CHECK (semantic_size >= 1),
    policy_contract smallint NOT NULL CHECK (policy_contract = 1),
    CHECK ((owner_kind = 1 AND semantic_size <= 2048) OR
           (owner_kind = 2 AND semantic_size <= 10240)),
    PRIMARY KEY (environment_id, account_id, owner_id, policy_name),
    UNIQUE (environment_id, account_id, owner_id, policy_slot),
    FOREIGN KEY (environment_id, account_id, owner_id, owner_kind)
        REFERENCES aervium_identity.live_principal (environment_id, account_id, public_id, kind)
        ON UPDATE NO ACTION ON DELETE NO ACTION
);
```

This gives at most 100 live users (including bootstrap), 100 roles and ten policies
per principal. Slots can be reused for different live objects after explicit
removal; immutable lifetime history/generations/secret-record IDs cannot. Policy
names remain case-sensitive, as existing Go maps require. No SQL sorting under
host-default locale may replace bytewise Go name/key order for public pagination.

Policy/trust `bytea` preserves submitted UTF8 bytes, whitespace and escape spelling,
not JSONB, normalized SQL JSON or serialized parsed Go values. The ceiling 262,144
bytes covers the current parser's 131,072 Latin-1-range rune limit; it does not
increase the 1-MiB body/other ingress limits. Contract 1 means the current restricted
M1 parser/evaluator, including duplicate/unknown-field rejection and denial rules.
Reparse on admission, recompute non-whitespace **rune** size and require stored size
agreement. Enforce aggregate 2,048 user / 10,240 role semantic-size budgets under
the anchor before replacing a policy; ten separately valid rows do not establish
that aggregate. Role trust has its own 2,048 budget. Preserve Description absence
versus an explicitly supplied empty string; apply current rune grammar (HT/LF/CR
or U+0020–U+00FF) in Go in addition to the SQL length ceiling. No new JSON grammar,
policy action, trust principal or field is admitted by these constraints.

## Candidate resolved trust bindings

Reparsing a retained trust ARN through today's name lookup can grant an old policy
to a recreated user. Instead persist each statement/principal ordinal's original
root/user resolution alongside raw trust text. Root remains account delegation;
a user resolution references the immutable lifetime, including its original ARN,
not the live user row. Deleting that user is still allowed after keys/policies are
removed; retaining the old binding cannot authorize the new same-name user.

```sql
CREATE TABLE aervium_identity.trust_binding (
    environment_id bytea NOT NULL,
    account_id bytea NOT NULL,
    role_id text COLLATE "C" NOT NULL,
    role_kind smallint NOT NULL CHECK (role_kind = 2),
    statement_ordinal smallint NOT NULL CHECK (statement_ordinal BETWEEN 0 AND 63),
    principal_ordinal smallint NOT NULL CHECK (principal_ordinal BETWEEN 0 AND 2047),
    binding_slot smallint NOT NULL CHECK (binding_slot BETWEEN 1 AND 2048),
    source_arn text COLLATE "C" NOT NULL CHECK (octet_length(source_arn) BETWEEN 1 AND 2048),
    is_root boolean NOT NULL,
    user_id text COLLATE "C",
    user_kind smallint NOT NULL CHECK (user_kind = 1),
    CHECK ((is_root AND user_id IS NULL AND
            source_arn = 'arn:aws:iam::' || convert_from(account_id, 'UTF8') || ':root') OR
           (NOT is_root AND user_id IS NOT NULL)),
    PRIMARY KEY (environment_id, account_id, role_id, statement_ordinal, principal_ordinal),
    UNIQUE (environment_id, account_id, role_id, binding_slot),
    FOREIGN KEY (environment_id, account_id, role_id, role_kind)
        REFERENCES aervium_identity.live_principal (environment_id, account_id, public_id, kind)
        ON UPDATE NO ACTION ON DELETE NO ACTION,
    FOREIGN KEY (environment_id, account_id, user_id, user_kind, source_arn)
        REFERENCES aervium_identity.object_lifetime
            (environment_id, account_id, public_id, kind, original_arn)
        ON UPDATE NO ACTION ON DELETE NO ACTION
);
```

Each role has at most 2,048 binding slots, a conservative row-count ceiling derived
from its existing 2,048 non-whitespace-rune trust budget (each principal needs at
least one such rune). Slots are unique within the complete live binding set; they
may be reused only when replacing that set atomically, never to reinterpret an
old user ID. Validate ordinal/slot completeness with bounded read limits before
allocating a parsed document; excess rows reject instead of unbounded loading.

At trust write, use locked current users, preserve parser statement/Principal/AWS
order (including duplicates) and save one binding per principal. Replace the raw
text, size/version and complete binding set atomically with audit. At startup and
locked reload, require exact principal count/ordinals/source ARN/root-vs-user
shape and consistent repeated-ARN bindings. Parse syntax/actions/effects/ExternalId
from raw text, supplying only the saved immutable user resolution. Never call
current name/ARN lookup to repair missing or old bindings. Root has null user ID;
MATCH SIMPLE skips that user FK only for the explicitly checked root branch.
Unused/missing/duplicate/mismatched bindings or unknown contract reject the whole
role, before listeners/decisions. Source-level parser reuse needs a reviewed
adapter/test slice; these rows do not add a new production parser API.

## Candidate credential and signing-secret relations

IAM keys belong to live users; sessions belong to immutable IDs of live roles.
No session FK binds its issuing source access key/user: source-key deactivation or
user deletion does not revoke an independently issued role session. Revalidate
current role policies on later session requests; do not freeze an issuance-time
policy snapshot. Role deletion removes all its sessions in the same audited outer
transaction before removing the role; no same-name recreation inherits them.

```sql
CREATE TABLE aervium_identity.live_credential (
    environment_id bytea NOT NULL,
    account_id bytea NOT NULL,
    public_id text COLLATE "C" NOT NULL,
    kind smallint NOT NULL CHECK (kind IN (3, 4)),
    owner_id text COLLATE "C" NOT NULL,
    owner_kind smallint NOT NULL,
    live_slot smallint NOT NULL,
    status text COLLATE "C",
    session_name text COLLATE "C",
    token_hash bytea,
    issued_seconds bigint NOT NULL CHECK (issued_seconds BETWEEN 0 AND 253402300799),
    issued_nanoseconds integer NOT NULL CHECK (issued_nanoseconds BETWEEN 0 AND 999999999),
    expires_seconds bigint,
    expires_nanoseconds integer,
    CHECK ((kind = 3 AND owner_kind = 1 AND live_slot BETWEEN 1 AND 2
            AND status IS NOT NULL AND status IN ('Active', 'Inactive')
            AND session_name IS NULL AND token_hash IS NULL
            AND expires_seconds IS NULL AND expires_nanoseconds IS NULL) OR
           (kind = 4 AND owner_kind = 2 AND live_slot BETWEEN 1 AND 1000 AND status IS NULL
            AND session_name IS NOT NULL AND octet_length(session_name) BETWEEN 2 AND 64
            AND session_name ~ '^[A-Za-z0-9_+=,.@-]+$'
            AND token_hash IS NOT NULL AND octet_length(token_hash) = 32
            AND expires_seconds IS NOT NULL AND expires_seconds BETWEEN 0 AND 253402300799
            AND expires_nanoseconds IS NOT NULL AND expires_nanoseconds = issued_nanoseconds
            AND expires_seconds - issued_seconds BETWEEN 900 AND 43200)),
    PRIMARY KEY (environment_id, account_id, public_id),
    UNIQUE (environment_id, account_id, public_id, kind),
    UNIQUE (environment_id, account_id, owner_id, kind, live_slot),
    FOREIGN KEY (environment_id, account_id, public_id, kind)
        REFERENCES aervium_identity.object_lifetime (environment_id, account_id, public_id, kind)
        ON UPDATE NO ACTION ON DELETE NO ACTION,
    FOREIGN KEY (environment_id, account_id, owner_id, owner_kind)
        REFERENCES aervium_identity.live_principal (environment_id, account_id, public_id, kind)
        ON UPDATE NO ACTION ON DELETE NO ACTION
);
CREATE UNIQUE INDEX live_session_slot
    ON aervium_identity.live_credential (environment_id, account_id, live_slot) WHERE kind = 4;

CREATE TABLE aervium_identity.credential_secret (
    environment_id bytea NOT NULL,
    account_id bytea NOT NULL,
    public_id text COLLATE "C" NOT NULL,
    kind smallint NOT NULL CHECK (kind IN (3, 4)),
    secret_record_id bytea NOT NULL,
    purpose smallint NOT NULL,
    wrapping_key_id bytea NOT NULL,
    envelope_contract smallint NOT NULL CHECK (envelope_contract = 1),
    payload_contract smallint NOT NULL CHECK (payload_contract = 1),
    envelope bytea NOT NULL CHECK (octet_length(envelope) = 106),
    CHECK ((kind = 3 AND purpose = 1) OR (kind = 4 AND purpose = 2)),
    PRIMARY KEY (environment_id, account_id, public_id),
    FOREIGN KEY (environment_id, account_id, public_id, kind)
        REFERENCES aervium_identity.live_credential (environment_id, account_id, public_id, kind)
        ON UPDATE NO ACTION ON DELETE NO ACTION,
    FOREIGN KEY (environment_id, account_id, public_id, kind, secret_record_id)
        REFERENCES aervium_identity.object_lifetime
            (environment_id, account_id, public_id, kind, secret_record_id)
        ON UPDATE NO ACTION ON DELETE NO ACTION,
    FOREIGN KEY (environment_id, account_id, wrapping_key_id)
        REFERENCES aervium_bookkeeping.wrapping_key_lifetime
            (environment_id, account_id, wrapping_key_id)
        ON UPDATE NO ACTION ON DELETE NO ACTION
);
```

The global session-slot index caps retained live-credential session rows at 1,000
across roles; IAM slots cap two keys per user, including bootstrap keys. Startup
never extends original issued/expiry fields. A locked AssumeRole sweep may remove
expired session ciphertext/live rows with audited state handling; registry history
remains. A read/status diagnostic does not sweep. Original expiry is live only
when confirmed decision time is strictly below it, with existing default 3,600 /
requested 900–43,200 seconds and current role maximum checked at issuance. Repeated
session names may have different credentials; no uniqueness is imposed on them.
Derive assumed-role UserId/ARN from immutable role ID, preserved role name and
session name, using the unchanged M1 wire forms. Store only the 32-byte SHA-256
token hash; there is no retained plaintext token or redelivery path.

Signing payload v1 is exactly 46 plaintext bytes; envelope v1 adds 32 header and
28 nonce/tag bytes, so each credential envelope is exactly 106 bytes. Length alone
is not authentication. Obtain context/purpose/immutable secret ID/wrapping key
from locked rows, parse unchanged header/versions, require key/purpose agreement,
authenticate AEAD and decode the typed frame before internal signing use. Require
exactly one secret row per live credential; FKs establish ownership but do not
establish that completeness or cryptographic validity. Confirm time/custody and
reservation before private Seal; no caller SQL/row/ordinal grants that permission.
A retained encrypted signing secret still cannot be delivered again after initial
commit; the one-time result/profile exists only in the admitted delivery path.

## State transitions, privilege boundary and remaining admission

All reads/GetCallerIdentity and writes use the admitted one in-process slot,
account-anchor FOR UPDATE and subsequent Read Committed reload. Account-state
floor checks, current status/generation/ID, role/session expiry, policy/trust and
quotas are authoritative only there; ingress lookup is provisional. Reserve exact
terminal audit capacity before a decision; commit registry/floor/live/secret
changes and the required redacted attempt/result records atomically. Missing
versioned audit admission prevents product writes even when these rows are valid.
Separately confirmed time floors/attempts survive outer rollback, as already
admitted; this proposal adds no third independent bookkeeping transaction.

| Transition | Explicit ordering under the same outer transaction |
| --- | --- |
| New user/role/key/session | Check live/history/quota/time, allocate above floor, insert immutable registry and live metadata, required trust/secret children, validate completeness, add audit and commit before success/delivery |
| Policy/trust replacement | Parse/check complete aggregate first; atomically replace text/size and exact binding set with audit; failure retains old text/bindings |
| User deletion | Require no IAM keys/inline policies; delete only live user, retain registry and other roles' old trust bindings |
| IAM key deletion | Delete signing-secret child then live credential; retain lifetime/generation/secret ID history |
| Role deletion | Require no inline policies; remove session secret/live rows and role-owned trust bindings, then live role; retain all lifetimes |
| Expired-session sweep | Confirm decision time; remove expired secret/live rows only inside admitted state/audit operation; preserve floor/history |
| Wrapping-key rotation | Offline ownership and committed fresh key registration precede outer work; re-encrypt all retained secrets with their same immutable IDs and confirmed new attempts; active switch and audit commit together |
| Restore | Preserve authenticated history/floor; register fresh wrapping material, invalidate old user keys/sessions and replace TLS/cursors before serving; new bootstrap credential consumes fresh lifetime/secret ID within live key quota; no resetting history to create capacity |

Account floor monotonicity, aggregate semantic sizes, canonical ARN equality,
complete trust/secret sets and current-duration/policy authorization are validated
by the integrated locked implementation and native/public tests. SQL constraints
alone do not establish those cross-row invariants or prevent a trusted writer
from issuing arbitrary direct DML. Do not install a trigger that rereads/locks
account or wrapping-key catalog identities on the bookkeeping connection; actual
FK locks and referenced identities must pass the admitted lock matrix.

Propose these subset privileges after final ownership/default/PUBLIC revocation:
service SELECT on all seven identity relations; INSERT only on `object_lifetime`,
`live_principal`, `inline_policy`, `trust_binding`, `live_credential` and
`credential_secret`; DELETE only on those five live/child relations, never history
or account state. Grant service column UPDATE only on `account_state.allocation_floor`,
`live_principal.(trust_document, trust_size, policy_contract, binding_contract)`,
`inline_policy.(document, semantic_size, policy_contract)` and
`live_credential.status`. The current public API has no user/role rename/path,
description/max-session update, credential owner/generation/time/hash change or
secret replacement action, so none receives service UPDATE. NO ACTION FKs require
explicit deletion order; no implicit cascade substitutes for public DeleteConflict.

The canonical peer-mapped service login is `aervium_runtime` from the admitted
configuration; there is no alternate runtime role override.

Runtime gets no active-key/secret-envelope UPDATE, account INSERT, lifetime UPDATE/
DELETE, TRUNCATE, DDL, owner/membership or SET ROLE escalation. Trusted offline
migration/rotation/restore needs separately admitted grants to update ciphertext/
active key while preserving immutable columns and live quotas; it is never the
service login. Final exact ACL SQL, creator default privileges, complete catalog
hash/version admission and native peer-role evidence belong in the complete
manifest review; this subset is not a grant bootstrap script. The bookkeeping
executor gets **no access** to these identity relations. Database/host write
administrators and a compromised writer remain trusted metadata boundaries;
encryption does not authenticate all authorization state against them.

The [planned I01–I16 Test Design](identity-state-schema-test-design-v1.md) refines
native relational and public lifecycle cases. All are unexecuted. Existing codec,
M1 client or merged design receipts do not qualify durable restart/authorization.
Full audit/export and certificate/cursor/format/operator admission, private live
custody/time/Seal and source/native/public/crash/resource checks remain open under
#110/#112/#106/#107/#105. AWS comparison and measured AMD64 performance remain
deferred. This PR adds no executable SQL, product module, runtime dependency,
Action, tracking service, live database/service or invented delivery date.
