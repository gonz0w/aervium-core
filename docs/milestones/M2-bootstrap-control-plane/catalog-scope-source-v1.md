# Fixed catalog scope collector — qualification source v1

This source continuation implements part of the admitted
[projection contract](catalog-projection-contract-v1.md), under Core #110/#217.
It supplies an actual fixed SQL extractor and independent semantic/byte comparator
for the schema/database discovery foundation. It does not implement the complete
ten-family projection, a native adapter, installed profile, C13 protocol or command
admission. `native_catalog_baseline` stays null and activation stays false.

`internal/catalogscope.Collect` consumes the existing `catalogroles.Session/Rows`
interfaces. A later trusted qualification adapter must already own the actual
runtime or migrator peer, exact private target, read-only coherent transaction and
fixed session settings. The fixture target is exactly `aervium_fixture`; the only
peer strings are `aervium_runtime` and `aervium_migrator`. No adapter, database dial,
caller SQL, SQL directory, worker command or permission callback is added.
The existing four-query `catalogworker` protocol remains unchanged and cannot
carry this seven-query slice. `QueryText` only exposes its fixed embedded bytes
for a later reviewed adapter. Product connection and pre-use catalog integration
remain separate work.

## Exact SQL and semantic mapping

The seven statements are embedded from `internal/catalogscope/queries/s00.sql`
through `s06.sql`. Each observes only system catalogs, never application data,
passwords, expressions or credentials. Catalog joins that supply symbolic owner,
namespace, tablespace or argument identities are LEFT JOINs; a required missing
identity is rejected, not converted to an absent native value or discarded.

| Statement | Projection and independent source comparison | Inclusive result bound |
| --- | --- | --- |
| S00 | Actual session peer allowlist, current/session equality, exact fixture database and server version180006, effective fsync/full_page_writes/synchronous_commit. All five booleans/identity fields must positively match. | Exactly1; no FROM and no variable inventory. |
| S01 | Current database owner must be literal postgres, connections allowed, not a template; runtime/migrator CONNECT true and CREATE-or-TEMP false. Retain encoding, locale provider, five locale byte fields, tablespace, connection limit and ACL representation as bounded metadata, not independently qualified native expectations. |1 expected, LIMIT2. |
| S02 | Discover every reserved-prefix or protected-role-owned namespace plus public. Require exactly the five source schemas and public, exact source owner and actual login/executor USAGE/CREATE matrix. Retain ACL-default/empty representation independently. |6 expected, LIMIT7. |
| S03 | Expand current database and six schema ACLs into resolved grantor, tagged PUBLIC/role grantee, privilege and grant-option tuples. Source-required26 tuples must all occur exactly once; only the two possible public-owner tuples are optional captured metadata. PUBLIC, unknown roles/privileges/grantors, grant options and duplicate tuples reject. |At most28, LIMIT29. |
| S04 | Enumerate all non-index relations in the five schemas, not only known table names or kind=r. Require the exact18 names from the installation source, storage-owner ownership and ordinary persistent kind r/p. An extra view/sequence/partition/foreign table or same-count substitution rejects. |18 expected, LIMIT19. |
| S05 | Enumerate every function/procedure/overload in all five schemas. Require only reserve_attempt(bytea,bytea,bytea) and advance_time(bytea,bytea,int8,int4), kind f and bookkeeping-executor ownership. Argument positions are resolved to exact pg_catalog type names; the unused fourth reserve slot must be NULL. |2 expected, LIMIT3. |
| S06 | Boolean-only outside-scope denial. Discover protected-role ownership dependencies in this database/shared scope, and the explicitly listed reserved-prefix object classes. No outside name/value/address is returned or scanned. |0 expected, LIMIT1; first row rejects before Scan. |

S00 adds no native authority: a fake positive row or a session interface is not
proof of original peer/socket/process/cluster custody. Other admission and role
attributes remain the separate existing identity/role boundaries.

The source comparisons come from
[install.psql](schema-native-fixture-v1/install.psql) and the
[manifest](schema-manifest-v1.md): the five schemas and all18 tables are owned by
aervium_storage_owner; both functions are owned by aervium_bookkeeping_executor.
Both login roles have schema USAGE and database CONNECT, without CREATE/TEMP.
The executor has USAGE only on aervium_bookkeeping. Each owner retains its object
rights. The26 required ACL tuples are five database privileges and21 application
schema privileges. The optional public-owner USAGE/CREATE tuple presence remains
observable separately from effective rights and null/default representation.
No ordinary-role or PUBLIC grant is accepted on public.

S01 deliberately does not pin an unqualified locale, tablespace, encoding or
connection-limit default. These observations remain available for independent
two-install/profile review. Locale text is exact UTF-8 bytes encoded as lowercase
hex, including empty values. SQL checks raw and converted byte lengths before
returning the hex. The independent `locale_within_limit` predicate must be true:
an oversized nullable value cannot disappear into an apparently legitimate NULL.
Required collate/ctype NULL, malformed/uppercase/odd hex and invalid UTF-8 reject.
The original datlocale/daticurules/datcollversion NULLs stay JSON null, distinct
from empty strings. `acl_default=true` requires the SQL `acl_empty` result NULL;
an explicit array retains its actual empty/nonempty boolean. ACL expansion uses
the object-class default only for null, while retaining this original marker.

S06 uses pg_shdepend owner edges for all protected roles. In-scope namespace,
relation, function and type ownership is permitted for later detailed validation.
It permits a linked pg_toast table and its linked indexes, discovered from the
in-scope parent, without inventing their counts or names. Creator default-ACL
ownership is permitted only for the two admitted creator roles in global/app
scope. Unknown owner classes, unresolved owned objects, other namespaces, and
outside objects reject. Reserved-prefix class discovery covers relations,
functions, types, operators, opclasses, opfamilies, collations, conversions and
extensions outside the app schemas; reserved language/event-trigger/FDW/server/
tablespace names reject. S02 independently discovers reserved namespaces.
The literal pg_authid regclass is a dependency-class identity only: no pg_authid
or pg_shadow rows or password attributes are queried.

This foundation does **not** validate the permitted generated objects, in-scope
index/type/function semantics, default grants, arbitrary outside explicit grants,
complete ACL/effective-grant-option matrix, constraints, dependencies or role
memberships. In-scope extension and other denial families still need their full
extractors. Presence/link permissions in S06 do not claim those objects are valid.
The database metadata and scopes here cannot close any complete C/M case.

## Bytes, limits and original cleanup

Successful output has exactly seven members: `profile`, `scope_contract`, and
the five arrays `database`, `schemas`, `acl`, `tables`, `functions`.
Profile is pg18.6-fixture-scope-v1 and scope_contract is1. Records have exactly the
statement's declared column names/types. Each family sorts by its exact symbolic
key, with duplicate/missing/substituted source keys rejected. Peer names and raw
OIDs never enter the digest; both actual peers can produce identical artifacts.
The byte codec provides ASCII canonical JSON and one terminal LF. Compare
independently validates every field/set on **both** inputs before exact byte
comparison; equal malformed descriptors or a supplied digest cannot pass.

Candidate engineering ceilings: database locale fields at most4096 UTF-8 bytes
each, identifiers at most63 printable ASCII bytes, descriptor65536 bytes,
depth4,2048 structural nodes,32 values/keys per container and8192 decoded string
bytes. The fixed source sets fit these bounds; public-owner tuple presence is
captured without guessing an installed representation. These are proposed source
safety ceilings, not measured native transport/server/RSS/time limits or a complete
baseline. Every extra row is detected; there is no pagination, truncation, data
read or unbounded JSON/array aggregation. SQL planning/catalog scans/ACL expansion
and text conversion can still allocate before LIMIT. Native resource and actual
visibility qualification remain required.

One context captures min(original deadline, entry+5seconds) before the first
callback. All seven queries, result cleanup, session cleanup and final encoding
share it. Each result is closed before the next query; returned Rows are closed
even when Query reports an error. Session.Close is called once before output.
Missing/error/late rows or cleanup return a zero Result with fixed redacted errors.
ErrCleanup means the adapter/owner must retain original custody, not retry or
release. Context cancellation does not interrupt arbitrary I/O or prove exit;
Close must synchronously join original work and may remain blocked on uncertainty.

## Primary source mapping and remaining work

Exact PostgreSQL REL_18_6 declarations anchor the mappings:

- [pg_database.h](https://github.com/postgres/postgres/blob/REL_18_6/src/include/catalog/pg_database.h): owner, encoding, locale, tablespace, connection and ACL fields.
- [pg_namespace.h](https://github.com/postgres/postgres/blob/REL_18_6/src/include/catalog/pg_namespace.h) and [pg_namespace.dat](https://github.com/postgres/postgres/blob/REL_18_6/src/include/catalog/pg_namespace.dat): namespace owner/ACL, public's pg_database_owner identity.
- [pg_class.h](https://github.com/postgres/postgres/blob/REL_18_6/src/include/catalog/pg_class.h) and [pg_proc.h](https://github.com/postgres/postgres/blob/REL_18_6/src/include/catalog/pg_proc.h): namespace, owner, kind/persistence and ordered input-type references.
- [pg_shdepend.h](https://github.com/postgres/postgres/blob/REL_18_6/src/include/catalog/pg_shdepend.h) and [dependency.h](https://github.com/postgres/postgres/blob/REL_18_6/src/include/catalog/dependency.h): current/shared database owner-edge scope, distinct from ACL/default semantics.
- [ACL inquiry functions](https://www.postgresql.org/docs/18/functions-info.html#FUNCTIONS-INFO-ACCESS-PRIVILEGE) and [aclchk.c](https://github.com/postgres/postgres/blob/REL_18_6/src/backend/catalog/aclchk.c): null class defaults, resolved tuple expansion and actual privilege checks.

The narrowly inspected `TestScopePure` selection uses literal public catalog
metadata, fake synchronous Sessions/Rows, independent standard-library encoding,
same-count substitution/drift and terminal cleanup/cancellation faults. It runs
no SQL, driver, worker, child, files, credentials, private cryptography or native
collector. There is no production adapter or protocol change.

Next source work must complete exact relation/column and generated-object
extraction, then the remaining families, fixed worker transport and comparator.
Two real installations/different OIDs, actual role visibility, field/profile/
resource limits and drift require separate native qualification. C13 needs the
reviewed installed discovery/locking/snapshot/pre-use protocol before source may
replace the false installed gate. Operational, aggregate and publication holds,
historical failures and cancelled actions remain unchanged.
