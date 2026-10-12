# M2 bookkeeping physical schema — v1 candidate

Status: Admitted by maintainer merge of [Core PR #206](https://github.com/gonz0w/aervium-core/pull/206),
revision `6d71e2154686b67ac24094b89908a29b36ab89e0`, 2026-10-12. Owner @gonz0w.
Review: [Core #205](https://github.com/gonz0w/aervium-core/issues/205), bounded child of [Core schema gate #110](https://github.com/gonz0w/aervium-core/issues/110).
Requirements: M2-KEY-003, M2-TIME-001, M2-STATE-002, M2-AUDIT-001,
M2-CRASH-001/002, M2-OPS-001/002, M2-RESTORE-002,
M2-ROTATE-001/002 and M2-UPGRADE-002.
Authority: approved [PRD](PRD.md), [EDD](EDD.md), [TDD](TDD.md), admitted
[reservation contract](reservation-contract-v1.md), [time contract](time-state-contract-v1.md),
[configuration contract](config-target-contract-v1.md) and
[ADR-0005](../../adr/0005-m2-durable-time-admission.md).

This is a concrete review proposal for four relations and two functions, not a
migration or an installed schema. Merge admits only this bounded design. The
complete schema/version manifest, identity/trust/generation/session/certificate
and audit/export relations, operator contracts, privileges for those relations,
source/native SQL and driver evidence remain required under #110/#112 before
product state writes. This document's v1 is a contract revision, not a database
schema version. No current binary loads or executes these SQL blocks.

## Context and retained history

One `account_anchor` binds the installed environment and account. Its singleton
primary key limits the database to one context; its composite unique identity
supports exact FKs. Environment and key IDs are opaque nonzero 16-byte values.
Account identity is 12 binary ASCII decimal bytes, preserving leading zeroes;
use `bytea`, not numeric conversion, fixed-width padded text or locale collation.
Driver admission binds those exact bytes and validates every readback against the
held configuration/target. There is no implicit account or zero-row repair.

The wrapping-key lifetime catalog retains IDs after material leaves the local
ring. Propose **4,096 lifetime slots per installed account**, each immutable,
unique and never reused. This new storage bound requires maintainer admission;
it does not increase the 16 retained-material key-ring limit or the 2^24 attempt
cap. A slot is metadata, never a reservation ordinal or cryptographic permission.
The finite unique slot space bounds catalog and ledger row counts without a
concurrent COUNT-then-insert trigger. No sequence, allocator default or automatic
pruning is introduced. Offline registration selects a previously unused slot
under exclusive ownership; exhaustion stops registration before a new key file
is staged. No old slot/ID/count can be deleted, renumbered or reset to recover
capacity. Measure actual storage/admission resources at all 4,096 rows before
accepting the operator/resource gate; the row bound alone is no disk/RSS receipt.

A trusted migration/provisioning owner performs initial inserts in the separately
reviewed offline workflow. Insert the fresh catalog and zero ledger together,
then positively confirm that transaction before an outer operation references
the new lifetime. The durable key-file ordering from the reservation contract
still applies. No runtime caller receives INSERT/DELETE/TRUNCATE rights here.
FKs reject orphans but do not require every catalog row to have its ledger or the
anchor to have its watermark. Startup and offline registration must check that
completeness explicitly and reject missing rows; this subset does not pretend
DDL alone establishes the provisioning protocol or active-key authority.

## Candidate relation definitions

Create these objects inside one reviewed installation transaction, with the
trusted storage owner as relation/schema owner. The proposed schema name is
`aervium_bookkeeping`; it is private to this runtime. No application-trigger,
rule, generated expression, extension, RLS policy, implicit timestamp, cascade,
deferrable constraint or user-defined default belongs in this subset. Ordinary
PostgreSQL FK enforcement and unique indexes remain and must be inspected in the
native lock cases. All FKs are immediate and use NO ACTION.

```sql
CREATE TABLE aervium_bookkeeping.account_anchor (
    singleton smallint NOT NULL CHECK (singleton = 1),
    environment_id bytea NOT NULL CHECK (
        octet_length(environment_id) = 16 AND
        environment_id <> decode(repeat('00', 16), 'hex')),
    account_id bytea NOT NULL CHECK (
        octet_length(account_id) = 12 AND
        encode(account_id, 'hex') ~ '^(3[0-9]){12}$'),
    PRIMARY KEY (singleton),
    UNIQUE (environment_id, account_id)
);

CREATE TABLE aervium_bookkeeping.wrapping_key_lifetime (
    environment_id bytea NOT NULL,
    account_id bytea NOT NULL,
    wrapping_key_id bytea NOT NULL CHECK (
        octet_length(wrapping_key_id) = 16 AND
        wrapping_key_id <> decode(repeat('00', 16), 'hex')),
    lifetime_slot smallint NOT NULL CHECK (lifetime_slot BETWEEN 1 AND 4096),
    PRIMARY KEY (environment_id, account_id, wrapping_key_id),
    UNIQUE (environment_id, account_id, lifetime_slot),
    FOREIGN KEY (environment_id, account_id)
        REFERENCES aervium_bookkeeping.account_anchor (environment_id, account_id)
        ON UPDATE NO ACTION ON DELETE NO ACTION
);

CREATE TABLE aervium_bookkeeping.encryption_attempt (
    environment_id bytea NOT NULL,
    account_id bytea NOT NULL,
    wrapping_key_id bytea NOT NULL,
    attempts integer NOT NULL CHECK (attempts BETWEEN 0 AND 16777216),
    PRIMARY KEY (environment_id, account_id, wrapping_key_id),
    FOREIGN KEY (environment_id, account_id, wrapping_key_id)
        REFERENCES aervium_bookkeeping.wrapping_key_lifetime
            (environment_id, account_id, wrapping_key_id)
        ON UPDATE NO ACTION ON DELETE NO ACTION
);

CREATE TABLE aervium_bookkeeping.decision_watermark (
    environment_id bytea NOT NULL,
    account_id bytea NOT NULL,
    utc_seconds bigint NOT NULL CHECK (utc_seconds BETWEEN 0 AND 253402300799),
    nanoseconds integer NOT NULL CHECK (nanoseconds BETWEEN 0 AND 999999999),
    PRIMARY KEY (environment_id, account_id),
    FOREIGN KEY (environment_id, account_id)
        REFERENCES aervium_bookkeeping.account_anchor (environment_id, account_id)
        ON UPDATE NO ACTION ON DELETE NO ACTION
);
```

Bounds on referenced identities propagate to child rows through immediate FKs,
not duplicate, weaker parsing constraints. There is at most one anchor/watermark
and at most 4,096 catalog/attempt rows. A valid absent watermark, ledger or catalog
is still an admission failure. Arbitrary trusted DBA changes remain outside the
metadata integrity threat boundary; neither these CHECKs nor encryption provide
protection from a malicious privileged administrator.

The anchor is immutable application identity. Future active-key, generation,
bootstrap and audit state must use separately reviewed rows locked behind it;
do not add an active-key FK/update to this anchor or change catalog identifiers
inside the outer operation. That would require renewed lock analysis.

## Candidate functions and provisional results

Only these narrow functions mutate the counters/time pair for admitted service
and offline callers. Bind positional parameters in the future driver; never
interpolate SQL, use caller SQL/identifiers or expose these functions as public
APIs. A null argument produces no rows under STRICT. Missing/wrong bindings,
exhaustion or invalid/regressing time also produce no rows and are fixed private
admission failures. Database corruption/function/catalog mismatch rejects before
use; it cannot be repaired by a function call.

```sql
CREATE FUNCTION aervium_bookkeeping.reserve_attempt(
    bytea, bytea, bytea)
RETURNS TABLE (environment_id bytea, account_id bytea,
               wrapping_key_id bytea, ordinal integer)
LANGUAGE sql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path = pg_catalog, pg_temp
AS $body$
    UPDATE aervium_bookkeeping.encryption_attempt AS a
       SET attempts = a.attempts + 1
     WHERE a.environment_id = $1 AND a.account_id = $2
       AND a.wrapping_key_id = $3 AND a.attempts < 16777216
    RETURNING a.environment_id, a.account_id, a.wrapping_key_id, a.attempts;
$body$;

CREATE FUNCTION aervium_bookkeeping.advance_time(
    bytea, bytea, bigint, integer)
RETURNS TABLE (environment_id bytea, account_id bytea,
               utc_seconds bigint, nanoseconds integer)
LANGUAGE sql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path = pg_catalog, pg_temp
AS $body$
    UPDATE aervium_bookkeeping.decision_watermark AS w
       SET utc_seconds = $3, nanoseconds = $4
     WHERE w.environment_id = $1 AND w.account_id = $2
       AND $3 BETWEEN 0 AND 253402300799
       AND $4 BETWEEN 0 AND 999999999
       AND (w.utc_seconds, w.nanoseconds) <= ($3, $4)
    RETURNING w.environment_id, w.account_id, w.utc_seconds, w.nanoseconds;
$body$;
```

Equality intentionally executes an UPDATE and returns the exact same pair. The
function never reads the database clock, rounds a timestamp, grants a cached
permission or writes another relation. The reservation bound is fixed in the
body, with no caller count/cap/ordinal input. Its increment is safe within the
integer range already enforced by the relation. Both functions are single
non-retrying UPDATE bodies: no INSERT, upsert, catalog/account join, trigger
installation, active-key switch or automatic transaction management.

The future caller opens one bounded Read Committed bookkeeping transaction,
requires exactly one result, checks every binding/bound and (for time) exact
observed pair, then positively confirms COMMIT. Returned rows are provisional
metadata: the functions cannot commit and cannot establish live owner/custody,
clock source, private one-use Seal state, authorization or result delivery.
Discard the operation on uncertain acknowledgement; no later count/time query
turns that operation into permission. Apply the existing five-second operation
budget and confirmed-cleanup/shutdown policy without a new timeout or retry.

These definitions rely on PostgreSQL's documented
[UPDATE/RETURNING](https://www.postgresql.org/docs/18/sql-update.html) and
[Read Committed predicate recheck](https://www.postgresql.org/docs/18/transaction-iso.html#XACT-READ-COMMITTED).
They are source proposals, not proof that our installed catalog/driver obeys the
protocol. The future runtime must verify effective flush settings independently;
SECURITY DEFINER supplies no synchronous commit acknowledgement.

The fixed runtime login spelling below follows the admitted configuration: `aervium_runtime`.
The earlier candidate used `aervium_service`; Core #209 corrects that documentation
mismatch without installing SQL or changing role custody/privilege boundaries.

## Ownership and grants

Propose two non-login, non-superuser implementation owners:
`aervium_storage_owner` owns the schema/relations;
`aervium_bookkeeping_executor` owns the two functions and has only SELECT plus
column UPDATE on the two bookkeeping relations. Neither is granted as a member
to `aervium_runtime`, the peer-mapped runtime login role. No service membership,
SET ROLE, inherited grant or function ownership may bypass these restrictions.
The executor has no schema CREATE, account/catalog write, INSERT/DELETE/TRUNCATE,
DDL or role-administration privilege. No role has BYPASSRLS/CREATEDB/CREATEROLE/
REPLICATION beyond the separately trusted installation administrator's needs.

`aervium_migrator` is the separately peer-mapped trusted offline migration login;
its exact role membership/DDL authority and native peer mappings require complete
operator/manifest admission. It is never the runtime connection role. Provision,
rotation and restore remain stopped-writer/exclusive-owner actions, not SECURITY
DEFINER bypass functions. The SQL below specifies the exact subset grants once
these roles and objects exist; it is not a cluster-bootstrap script.

```sql
REVOKE ALL ON SCHEMA aervium_bookkeeping FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA aervium_bookkeeping FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA aervium_bookkeeping FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA aervium_bookkeeping FROM aervium_runtime;
REVOKE ALL ON ALL TABLES IN SCHEMA aervium_bookkeeping
    FROM aervium_bookkeeping_executor;
GRANT USAGE ON SCHEMA aervium_bookkeeping
    TO aervium_runtime, aervium_bookkeeping_executor, aervium_migrator;
GRANT SELECT ON aervium_bookkeeping.account_anchor,
    aervium_bookkeeping.wrapping_key_lifetime,
    aervium_bookkeeping.encryption_attempt,
    aervium_bookkeeping.decision_watermark TO aervium_runtime;
GRANT UPDATE (singleton) ON aervium_bookkeeping.account_anchor
    TO aervium_runtime;
GRANT SELECT ON aervium_bookkeeping.encryption_attempt,
    aervium_bookkeeping.decision_watermark TO aervium_bookkeeping_executor;
GRANT UPDATE (attempts) ON aervium_bookkeeping.encryption_attempt
    TO aervium_bookkeeping_executor;
GRANT UPDATE (utc_seconds, nanoseconds)
    ON aervium_bookkeeping.decision_watermark TO aervium_bookkeeping_executor;
ALTER FUNCTION aervium_bookkeeping.reserve_attempt(bytea, bytea, bytea)
    OWNER TO aervium_bookkeeping_executor;
ALTER FUNCTION aervium_bookkeeping.advance_time(bytea, bytea, bigint, integer)
    OWNER TO aervium_bookkeeping_executor;
REVOKE ALL ON FUNCTION aervium_bookkeeping.reserve_attempt(bytea, bytea, bytea),
    aervium_bookkeeping.advance_time(bytea, bytea, bigint, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION aervium_bookkeeping.reserve_attempt(bytea, bytea, bytea),
    aervium_bookkeeping.advance_time(bytea, bytea, bigint, integer)
    TO aervium_runtime, aervium_migrator;
```

PostgreSQL requires UPDATE privilege on at least one table column for
[SELECT FOR UPDATE](https://www.postgresql.org/docs/18/sql-select.html).
The service receives only `UPDATE(singleton)` on the anchor: its CHECK permits
only the existing value 1. It cannot change environment/account identity or
insert/delete the anchor. A no-op singleton UPDATE is possible under this grant;
it changes no identity and does not authorize skipping the prescribed outer
lock/reload protocol. Future identity tables need their own reviewed grants.

Ownership transfer requires temporary installer privileges, including schema
CREATE for the new function owner where PostgreSQL requires it; revoke them
inside the same installation transaction. Set default privileges for **every
actual future object-creating role** to revoke PUBLIC function EXECUTE and
relation privileges; the complete migration must record those creator roles.
Create, set final owners, revoke defaults/current grants and apply final grants
before COMMIT, so there is no publicly callable installation window. Verify
actual memberships/ACLs/owners and reject unexpected overloads/objects rather
than trusting these snippets to clean an existing unknown schema.

PostgreSQL's [function security guidance](https://www.postgresql.org/docs/18/sql-createfunction.html#SQL-CREATEFUNCTION-SECURITY)
and [privilege model](https://www.postgresql.org/docs/18/ddl-priv.html) motivate
qualified tables, a fixed `pg_catalog, pg_temp` path, PUBLIC revocation and a
non-login owner with narrow rights. Built-ins/types resolve from pg_catalog;
no application schema is searched. No untrusted role may create objects in
pg_catalog or this schema. Cluster/database/public-schema CREATE and TEMP rights,
role membership and peer authentication are also checked by the later complete
manifest/operator admission; no threat boundary against the trusted DBA follows.

## Lock order and offline transitions

| Connection | Permitted work in this subset |
| --- | --- |
| Dedicated guard | Session ownership only, retained through ordered shutdown |
| Outer authority | One account-anchor FOR UPDATE, then reload/authorize; no attempt/watermark UPDATE/row lock or catalog identity changes |
| Shared sequential bookkeeping | One pre-existing attempt UPDATE **or** watermark UPDATE, validate one provisional result, confirm COMMIT/cleanup before reuse |
| Export/reconciliation | At most one admitted connection; no bypass of ownership/account protocol |

Runtime may read metadata for admission, but cannot use detached count/time reads
as authority. Neither function updates an FK identity or accesses the anchor or
catalog in its body. Native inspection must establish that the installed FK
triggers do not introduce a parent-row wait for these non-key updates and that
the outer operation has not changed a referenced identity. Do not infer this
from the source alone. Relation-level locks, row-lock mode, trigger execution,
actual blocking and cleanup all belong in the planned native matrix.

Fresh catalog/ledger/watermark inserts and their FK checks happen offline,
without a held outer anchor lock on another connection. Commit and verify that
registration before beginning outer authority. Rotation uses a staged committed
new lifetime; activation occurs later in separately reviewed atomic identity
state, never by changing these context keys. Compatible migrations preserve
slots/IDs/counts/exact time pairs. Restore preserves authenticated source history
and floor, registers fresh destination material in an unused slot and performs
the admitted fresh-authority reset before serving. An exhausted source history
cannot be reset or renumbered to make restore/rotation succeed; operator recovery
must reject with a private capacity classification. Full backup/restore format
and interrupted-registration recovery remain separate design gates.

## Review and remaining acceptance

The [bookkeeping Test Design](bookkeeping-schema-test-design-v1.md) lists planned
B01–B14 catalog, permissions, bindings, lock contention and lifecycle cases.
All are unexecuted. No SQL parser, PostgreSQL fixture, database role, native VM,
pgx product integration or runtime has been created by this design PR. Foundation,
link/lint/tooling/secrets checks qualify the documents only. A later isolated
fixture PR must preserve the exact source/catalog/package/options/driver mapping,
failed/skipped results, connection budgets and complete teardown before claiming
SQL/native evidence. R01–R20 and T01–T16 remain their broader acceptance matrices.

Reviewing this candidate does not close #110, #112, #106/#107 or #105. The next
schema work must supply immutable identities, trust/generation/session/envelope
and certificate rows, atomic versioned audit/export accounting, complete format
manifest and creator/role/operator privilege admission. Private live time/Seal
permission and public/operator/crash/resource qualification remain implementation
gates. No extra AWS feature, dependency, Action, tracking service or delivery date
is added; AWS comparison and measured native AMD64 performance stay deferred.
