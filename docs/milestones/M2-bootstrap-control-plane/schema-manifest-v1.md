# M2 initial schema, creator, privilege and version manifest v1

Status: Admitted, 2026-10-12, through [Core PR #214](https://github.com/gonz0w/aervium-core/pull/214),
merge `f2dfcd644e934d54893600bc641cd59d75ded05d`. Bounded review: [Core #213](https://github.com/gonz0w/aervium-core/issues/213),
under [schema gate #110](https://github.com/gonz0w/aervium-core/issues/110).
Requirements: M2-STATE-001/002, M2-PAYLOAD-001/002, M2-KEY-001/003,
M2-TIME-001, M2-BOOT-001/002, M2-UPGRADE-001/002, M2-AUDIT-001,
M2-OPS-001/002 and M2-BUDGET-001. Authority: approved [PRD](PRD.md),
[EDD](EDD.md), [TDD](TDD.md), [configuration](config-target-contract-v1.md),
[bookkeeping](bookkeeping-schema-v1.md), [identity](identity-state-schema-v1.md),
[audit/export](audit-export-schema-v1.md) and [endpoint](endpoint-trust-schema-v1.md).

This candidate consolidates the four admitted physical subsets and proposes one
immutable installation record. It defines the initial privilege and admission
boundary, not an executable installer, installed catalog receipt or migration.
Maintainer merge admits this bounded design only. Exact compiled SQL, complete
native catalog baseline and private startup integration still require their own
review/evidence before first product writes. [M01–M16](schema-manifest-test-design-v1.md)
are planned; B/I/A/E/R/T cases retain their separate, unexecuted scope.

## Complete inventory and source identity

The initial application catalog comprises five private schemas, eighteen ordinary
persistent tables, two SQL functions and two explicitly declared unique indexes.
Primary-key/UNIQUE backing indexes, stock FK enforcement triggers automatically generated composite row types and internal
TOAST relations are additional PostgreSQL-generated objects, not missing entries
or permission for arbitrary extra objects. Their exact native inventory remains
part of the required baseline. No application view, sequence, partition, domain,
procedure, extension, trigger, rule, policy or generated/default column is admitted.

| Schema | Tables | Explicit indexes / functions |
| --- | --- | --- |
| aervium_bookkeeping | account_anchor, wrapping_key_lifetime, encryption_attempt, decision_watermark | reserve_attempt(bytea,bytea,bytea); advance_time(bytea,bytea,bigint,integer) |
| aervium_identity | object_lifetime, account_state, live_principal, inline_policy, trust_binding, live_credential, credential_secret | live_principal_name; live_session_slot |
| aervium_audit | audit_event, export_state | None |
| aervium_endpoint | record_lifetime, certificate, live_secret, active_state | None |
| aervium_manifest | installation | None |

The [source inventory](schema-source-inventory-v1.json) is a review descriptor,
not a runtime parser or a captured pg_catalog dump. Each CREATE declaration hash
is SHA-256 of its exact UTF-8 bytes, beginning at CREATE and ending at its terminating
semicolon, including interior whitespace/newlines. Function declarations end at
`$body$;`, not their inner statement's semicolon. No trailing newline is included.
The file records owners/actual creators and exact login-role DML rights. Reproduce
it from the linked SQL fences; no SQL parsing/database execution is claimed by
this lexical inventory check. Its bytes are UTF-8, two-space JSON indentation and
one terminal LF. No source hash is embedded in the same JSON file.

A future binary embeds SHA-256 of those exact inventory file bytes and separately
reviewed compiled SQL and normalized native catalog expectations. These constants
come from signed, reviewed Git/build inputs, never from a database-selected hash,
mutable local configuration, latest-main download or arbitrary SQL directory.
Changing a descriptor alone does not admit changed DDL. Hashing source bytes
cannot prove installed SQL semantics, ACLs, peer identity or native qualification.
`native_catalog_baseline` is deliberately null in this proposal; it cannot be
interpreted as permission to skip catalog validation or start a durable service.

## Immutable installation record and compatibility

Propose this sole new relation, created/owned by `aervium_storage_owner`:

```sql
CREATE TABLE aervium_manifest.installation (
    singleton smallint PRIMARY KEY CHECK (singleton = 1),
    schema_contract smallint NOT NULL CHECK (schema_contract = 1),
    source_inventory_contract smallint NOT NULL CHECK (source_inventory_contract = 1),
    catalog_contract smallint NOT NULL CHECK (catalog_contract = 1),
    config_contract smallint NOT NULL CHECK (config_contract = 1),
    key_file_contract smallint NOT NULL CHECK (key_file_contract = 1),
    envelope_contract smallint NOT NULL CHECK (envelope_contract = 1),
    payload_contract smallint NOT NULL CHECK (payload_contract = 1),
    policy_contract smallint NOT NULL CHECK (policy_contract = 1),
    binding_contract smallint NOT NULL CHECK (binding_contract = 1),
    reservation_contract smallint NOT NULL CHECK (reservation_contract = 1),
    time_contract smallint NOT NULL CHECK (time_contract = 1),
    audit_contract smallint NOT NULL CHECK (audit_contract = 1),
    certificate_contract smallint NOT NULL CHECK (certificate_contract = 1),
    cursor_contract smallint NOT NULL CHECK (cursor_contract = 1),
    source_inventory_sha256 bytea NOT NULL CHECK (octet_length(source_inventory_sha256) = 32)
);
```

The trusted installer inserts exactly one row in its installation transaction.
Neither login role can INSERT/UPDATE/DELETE it. The singleton is not account
identity and does not establish that provisioning succeeded: installation precedes
account creation, while the existing anchor independently binds held configuration,
key file and every account row. No environment/account duplication, bootstrap
secret, timestamp, migration history allocator or clock default is added here.

Initial read/write support is the exact all-v1 tuple and embedded source digest,
with separately admitted PostgreSQL 18.6/pgx v5.11.0 deployment provenance. These
dependency admissions do not add pgx to this PR's product module. Reject zero,
unknown, missing, mixed or newer versions, altered digest, extra/missing singleton
or any per-row contract differing from its expected constant. A valid manifest
row cannot override invalid envelopes, policies, trust, audit, certificates or
other catalog/data checks. An old binary must refuse incompatible data before
private use or listener binding; do not infer compatibility from a major version
range, ordered integer comparison or successfully parsed ciphertext.

No v1-to-v2 transition is approved here. Runtime never upgrades, repairs, creates
an empty store or rewrites a version marker. Later compatible migration needs
reviewed exact old/new SQL, catalog/inventory constants, allowed preservation and
rollback/backup evidence under #119. Any schema-changing phase uses the separately
trusted installer boundary; ordinary offline DML does not acquire DDL by calling
it migration. Do not edit the singleton to force an incompatible rollback.

## Roles, actual creators and installation boundary

| Role | Login | Final ownership / authority |
| --- | --- | --- |
| aervium_storage_owner | No | Five schemas, eighteen tables and their indexes; trusted installation only |
| aervium_bookkeeping_executor | No | Only the two bookkeeping functions; narrow counter/watermark grants |
| aervium_runtime | Yes | Fixed runtime peer identity; exact SELECT/DML/EXECUTE below |
| aervium_migrator | Yes | Distinct stopped-writer peer identity; exact offline SELECT/DML/EXECUTE below |

All four have NOSUPERUSER/NOCREATEDB/NOCREATEROLE/NOREPLICATION/NOBYPASSRLS;
login roles have NOINHERIT and no password authentication. No membership is
admitted into or out of these roles, including indirect/admin/SET/inherit options
and PostgreSQL predefined read/write/file/program/settings roles. No login can
SET ROLE to an owner/executor. The existing trusted installation administrator
is outside this four-role application boundary and can already bypass it; this
is not protection against a DBA or host write administrator. No new online
administration role or SECURITY DEFINER provisioning function is introduced.

The [operator v1 amendment](operator-contract-v1.md) extends this already trusted
offline installer through first-account bootstrap. It uses the independently
admitted installation-administrator binding, never a new runtime/migrator grant.
Key custody precedes separately confirmed anchor/watermark/lifetime/zero-ledger
registration, then the original outer state transaction and one-time profile.
Installation alone still creates no account; staged registration alone creates
no live account or bootstrap authority. All matrix grants and compiled SQL below
remain unchanged. The exact native administrator route is required before a
runnable provision entry. The approved [fixed installer binding](installer-binding-v1.md)
specifies root-to-existing-postgres expectations without installing auth records
or changing application SQL/grants/source inventory.

The future installer operates explicitly on the selected private database while
the writer is stopped, under held targets/exclusive environment ownership and
bounded connection accounting. It refuses unknown existing application objects
rather than running REVOKE/DROP over an arbitrary installation. The trusted
administrator temporarily grants database CREATE to the storage owner, then
uses SET LOCAL ROLE `aervium_storage_owner` for schemas/tables/indexes;
this is their **actual creator**, not merely a later final owner. Apply the
executor's final bookkeeping USAGE/SELECT/column UPDATE grants, temporarily grant
bookkeeping-schema CREATE, and SET LOCAL ROLE to that executor to create its two
functions, then revoke executor schema CREATE and storage-owner
database CREATE before the same transaction commits.
No function ownership transfer is required for this creation path. Preserve the
exact function bodies and attributes from the admitted bookkeeping specification.

Before any CREATE, remove global PUBLIC function EXECUTE and type USAGE defaults
for **both actual creators**. Remove extra global/per-schema default grants on application
objects for those roles; no default grant to login roles or PUBLIC is admitted.
New object grants are applied explicitly inside installation. PostgreSQL applies
the current creator's defaults, not inherited defaults or defaults of a later
owner; per-schema revocation cannot undo a global default grant. See
[ALTER DEFAULT PRIVILEGES](https://www.postgresql.org/docs/18/sql-alterdefaultprivileges.html).
The following is the required global function/type-default subset, not a bootstrap script:

```sql
ALTER DEFAULT PRIVILEGES FOR ROLE aervium_storage_owner
    REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE aervium_bookkeeping_executor
    REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE aervium_storage_owner
    REVOKE USAGE ON TYPES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE aervium_bookkeeping_executor
    REVOKE USAGE ON TYPES FROM PUBLIC;
```

Verify both creators' resolved defaults, current owners, object/column ACLs and
all final grants before COMMIT. Null ACLs are resolved to PostgreSQL defaults;
null does not mean no PUBLIC rights. Owner's implicit privileges remain. Include
the automatically generated composite row types and their current
type ACLs in that verification. PostgreSQL 18.6 table row types do not inherit the
creator's type-default revocation; explicitly REVOKE USAGE ON TYPE for each
table's qualified row type in the same installation transaction. Automatically
generated array types derive effective privileges from their element row type;
do not interpret their null ACL as an independent PUBLIC grant or attempt a
separate array-type GRANT/REVOKE. Verify both row and array effective rights. See
the [pinned PostgreSQL 18.6 privilege implementation](https://github.com/postgres/postgres/blob/REL_18_6/src/backend/catalog/aclchk.c). Type USAGE controls creation of dependent objects,
not ordinary SELECT of typed values; the login roles need no type-creation grant.
See the [privilege model](https://www.postgresql.org/docs/18/ddl-priv.html). No
PUBLIC EXECUTE/USAGE/table right or login grant option may survive on application
objects. Revoke PUBLIC CREATE/USAGE on the database's public schema, and PUBLIC
CREATE/TEMPORARY/CONNECT on the dedicated database; explicitly grant CONNECT only
to the two application login roles (the trusted database owner/admin retains
implicit authority). No application role has database/schema CREATE or TEMPORARY.
No arbitrary built-in function revocation across the cluster is proposed: normal
pg_catalog helpers/advisory locks remain distinct from application EXECUTE rights.

Peer role/OS-user mapping, private socket/database identity, authentication rules,
server settings and installed dependency provenance must be checked by their
native/operator owners under #108/#111/#112. Passwords, connection environment,
TCP fallback and caller role/schema overrides cannot replace that evidence.
Default privileges and roles are cluster-shared; installation must refuse
unexpected preexisting application roles/defaults rather than silently widening
or changing unrelated deployments. No cluster changes run in this design PR.

## Exact final relation and function privileges

Both login roles receive USAGE on the five application schemas and SELECT on all
eighteen tables. The executor receives USAGE only on aervium_bookkeeping, SELECT
only on encryption_attempt/decision_watermark and UPDATE only on attempts or
(utc_seconds,nanoseconds), respectively. No executor application INSERT/DELETE,
TRUNCATE, REFERENCES, trigger/DDL or other-table access is admitted. Its function
ownership inherently grants function rights; both login roles get EXECUTE on the
two exact admitted signatures, without grant options. No overload is allowed.

The following matrix is exhaustive beyond SELECT; omitted rights are denied.
Offline rights apply only to the distinct migrator, with the writer stopped and
held exclusive ownership. They do not independently authorize an operator action.
Runtime grants exactly preserve the four admitted schema subsets.

| Relation (schema implied by inventory) | Runtime | Offline migrator |
| --- | --- | --- |
| account_anchor | UPDATE(singleton), solely required for FOR UPDATE | INSERT; UPDATE(singleton) |
| wrapping_key_lifetime | None | INSERT |
| encryption_attempt | None | INSERT |
| decision_watermark | None | INSERT |
| object_lifetime | INSERT | INSERT |
| account_state | UPDATE(allocation_floor) | INSERT; UPDATE(allocation_floor, active_wrapping_key_id) |
| live_principal | INSERT; DELETE; UPDATE(trust_document, trust_size, policy_contract, binding_contract) | Same as runtime |
| inline_policy | INSERT; DELETE; UPDATE(document, semantic_size, policy_contract) | Same as runtime |
| trust_binding | INSERT; DELETE | Same as runtime |
| live_credential | INSERT; DELETE; UPDATE(status) | Same as runtime |
| credential_secret | INSERT; DELETE | INSERT; DELETE; UPDATE(wrapping_key_id, envelope) |
| audit_event | INSERT | INSERT |
| export_state | UPDATE(last_sequence, exported_through, pending_records, pending_bytes) | INSERT; same UPDATE as runtime |
| record_lifetime | None | INSERT |
| certificate | None | INSERT |
| live_secret | None | INSERT; DELETE; UPDATE(wrapping_key_id, envelope) |
| active_state | None | INSERT; UPDATE(ca_record_id, leaf_record_id, cursor_record_id) |
| installation | None | None |

INSERT privilege cannot express "initial creation only" or "zero counter only".
The trusted offline implementation must enforce exact initial values, context,
quotas, immutable history and allowed phase; it cannot reset/delete counters,
watermark, lifetimes, certificates or audit history to recover capacity. Nonzero
confirmed time/attempt changes use only the admitted SECURITY DEFINER functions,
never direct migrator UPDATE. SQL grants do not prove monotonic allocation floor,
complete secret/trust sets, canonical bytes, audit capacity or cryptographic use.
No broad UPDATE ALL TABLES or owner membership substitutes for this matrix.
Explicit deletion order preserves immediate NO ACTION FKs; there is no cascade.

Offline re-encryption changes only ciphertext/wrapping-key references with the
same record IDs and purpose/format. Active wrapping-key/pointer switches, required
audit and live-set checks commit together under the admitted protocol. The original
bootstrap_user_id cannot be rewritten; absent/deleted bootstrap handling must be
reviewed in #111 before provision/restore delivery. Certificate renewal still
needs its own operator/audit-action admission. No metadata grant invents a renewal
command or permits using Migrate as an unreviewed renewal audit action.

## Installed catalog admission and bounded startup

The [proposed projection refinement](catalog-projection-contract-v1.md) and
[focused Test Design](catalog-projection-test-design-v1.md), under Core #217,
make the symbolic identity/comparison/visibility/collection boundary reviewable.
They remain proposed, with no complete native baseline or runtime admission;
the source inventory's null baseline remains a startup rejection.

A reviewed native baseline must resolve installed OIDs to qualified names and
ordered column identities, comparing a stable symbolic descriptor against embedded
expectations. Database OIDs, relfilenodes, physical sizes, statistics, live rows and
incidental query ordering are not hashes of schema meaning. Do not compare source
DDL bytes directly with server-deparsed SQL, normalize away semantic differences,
or ask the installed database to supply the expected fingerprint.

The required projection covers the following with exact allowlists:

- Schemas/owners and all application objects, relation kind/persistence, column
  order/types/typmods/collations/nullability, no dropped/generated/identity/default
  columns, no inheritance/partitions or RLS policies. Existing explicit text
  COLLATE "C" is preserved; do not silently accept another collation/provider.
- All NOT NULL/CHECK/PK/UNIQUE/FK definitions, ordered referenced keys/equality
  operators, valid/enforced constraints, immediate nondeferrable behavior, MATCH
  SIMPLE and NO ACTION update/delete. Stock FK triggers remain enabled and tied
  to the expected constraint and trusted pg_catalog RI functions. Arbitrary user
  triggers/rules are rejected. PostgreSQL 18 exposes enforced and validated flags
  separately in [pg_constraint](https://www.postgresql.org/docs/18/catalog-pg-constraint.html).
- Every explicit/backing index: owner/relation, valid/ready/live flags, method,
  key order, uniqueness, expressions, opclasses/collations and predicate. Include
  live_principal_name and the kind=4 live_session_slot partial index. No extra
  index or changed predicate is accepted merely because a name/hash matches.
- Exact function signatures/results/argument modes/body/language/owner/ACL,
  VOLATILE/STRICT/SECURITY DEFINER/PARALLEL UNSAFE, fixed pg_catalog,pg_temp search
  path and absence of unexpected defaults, support functions or configuration.
  Compare stored body and reviewed [pg_proc](https://www.postgresql.org/docs/18/catalog-pg-proc.html)
  attributes; a same-named replacement is not equivalent admission.
- Current schema/table/row-type/column/function ACLs, resolved creator default privileges,
  database/public-schema permissions, role attributes and membership edges in
  both directions. Check effective rights as well as explicit ACL representation;
  [pg_auth_members](https://www.postgresql.org/docs/18/catalog-pg-auth-members.html)
  carries distinct admin/inherit/SET options. Reject extra ownership/grant options.

PostgreSQL's trusted system catalog/standard internal objects remain a separate
pinned native provenance boundary. Do not reject the stock plpgsql extension or
TOAST merely for existing, or allow arbitrary extension-created app objects.
Application functions use SQL only. No unreviewed file/network/extension privilege
or privileged catalog-read helper is added to obtain the projection. If a required
setting/catalog identity is invisible to the login role, refuse admission and
resolve that observation in a reviewed native design; do not grant a broad
predefined administrator role to make the query pass.

Admission uses held configuration/key/process ownership and the exclusive writer
guard, fixed database/peer role and positive effective fsync/full_page_writes/
synchronous_commit settings. It precedes envelopes/private use and listener bind.
Read the catalog in a bounded coherent transaction; protect the expected relations
against concurrent DDL for the read and reject/revalidate drift before protected
use. A startup check cannot prevent a trusted DBA's later arbitrary alteration;
all ordinary app roles lack DDL and remain under the held ownership boundary.
The exact locking/query/lifetime implementation belongs to #112 and its native
fault matrix, not a promise supplied by a descriptor alone.

Bound each inventory query to expected cardinality plus one, reject overflow and
missing/duplicate results, and cap each field/aggregate from the reviewed native
baseline. Never truncate an extra object into apparent equality or page forever.
No guessed catalog counts or digest is admitted: the baseline must enumerate
constraints/indexes/generated internals and reviewed query bounds. All startup/
operator observations and reconciliation fit the existing four-connection total,
five-second API/dependency bounds and reviewed operator deadline. Waiting requests
hold none. A new catalog connection is not free extra capacity. A deadline or
cancelled query does not prove worker exit; retain owned connections/descriptors/
private resources until confirmed cleanup, with sticky failure on uncertainty.

## Evidence and next boundaries

Core PR #206 (`6d71e2154686b67ac24094b89908a29b36ab89e0`), #208
(`d40ec9fd091c1177a99cf12eb1d685fb496a9229`), #210
(`5cc8dffc4c1157a04f591bda6c764b022b67dda0`) and #212
(`19263df19bf41104d2145fd8ada4e58496457be0`) admit the four physical subsets.
B01–B14, I01–I16, A01–A16 and E01–E18 remain planned. Existing native dependency,
M1 public/client and isolated custody/codec/time receipts retain their own sources
and limitations; none qualifies this complete installed catalog or runtime.

Next, review/qualify the exact compiled initial SQL and native symbolic catalog/
ACL baseline in an isolated disposable fixture before first product use; address
#111 installer/provision initialization/recovery ordering before product delivery.
Full #110/#112/#108/#105/#106/#107/#119 and public/operator/resource/release
acceptance stay open. No runtime module/dependency, executable install SQL, Actions
workflow, paid synchronization, key generation or live system change is made.
AWS comparison and measured AMD64 performance remain explicitly deferred.
