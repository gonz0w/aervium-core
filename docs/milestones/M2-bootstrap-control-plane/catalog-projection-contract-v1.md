# M2 symbolic catalog projection and baseline collection — v1

Status: Admitted through [Core PR #218](https://github.com/gonz0w/aervium-core/pull/218),
merge `58ad7ecde7982be6ddf74efcc205b8405b8b54ac`, 2026-10-12. Bounded review:
[Core #217](https://github.com/gonz0w/aervium-core/issues/217), under
[schema gate #110](https://github.com/gonz0w/aervium-core/issues/110).
Requirements: M2-STATE-002, M2-UPGRADE-002, M2-BOOT-001/002,
M2-OPS-001/002 and M2-BUDGET-001. Authority: approved [PRD](PRD.md),
[EDD](EDD.md), [TDD](TDD.md), [schema manifest](schema-manifest-v1.md),
[configuration](config-target-contract-v1.md) and
[M01–M16](schema-manifest-test-design-v1.md).

This contract specifies the comparison boundary needed to collect a complete
native baseline. Maintainer merge admitted this design only. The
[isolated canonical-byte component](../../testing/M2-catalog-byte-components.md)
supplies portable C03/C12 grammar/budget subsets. No extractor, semantic comparison,
captured complete baseline or startup integration is implemented here. The
[focused Test Design](catalog-projection-test-design-v1.md) remains planned beyond
those explicit subsets; no full C01–C14 pass is asserted.

## Existing evidence and authority

Maintainer-merged [Core PR #216](https://github.com/gonz0w/aervium-core/pull/216),
merge `bd956cf967bc451057946e76335f70059decc0c6`, supplies the
[disposable SQL/ACL fixture](schema-native-fixture-v1/README.md). Its
[receipt](schema-native-fixture-receipt-2026-10-12.json) records 172 passing native
observations at signed fixture source `b51f501fc3d658cea43eb706ac0bdad1fd8ea600`,
with four failed attempts retained. Its columns/constraints projection is
explicitly **not** a runtime baseline. It does not enumerate every generated
object, provide complete semantic fields, prove two-install equality or test
catalog drift. Inherited builder advisories remain recorded without a waiver.

The exact source inventory SHA-256 remains
`3dc3fc8cf89d01876cbb688bd6e4e9fc52238e06e62299fb03b54b23490090d8`.
Its `native_catalog_baseline` remains null. This proposal leaves its bytes,
the admitted CREATE declarations and the qualified SQL/controller unchanged.
A null baseline, incomplete family, unavailable observation or unreviewed bound
always rejects admission before private use/listener bind.

There are three distinct inputs:

1. Reviewed source inventory and exact compiled SQL identify intended structure.
2. A later reviewed native profile binds extractor revision/query hashes, pinned
   PostgreSQL/package/OS provenance, complete symbolic records and exact limits.
3. A later protected observation is compared with those embedded expectations.

The expected profile cannot come from the target database, a mutable configuration
hash, latest-main download, arbitrary SQL directory or successful earlier receipt.
Native output is evidence to review, not self-authorizing expectations. The future
binary embeds the admitted profile and its digest from signed build inputs.
The fixture database owner is `postgres`; that collection profile supplies no
product administrator authority. The separately approved [installer binding](installer-binding-v1.md)
selects existing literal `postgres` for original root, with independent native
socket/process/cluster/source qualification still required under
[#111](https://github.com/gonz0w/aervium-core/issues/111). Fixture identity/handoff
and historical receipts cannot substitute for that product owner.

## Symbolic identity and discovery

Each record has a family, a symbolic key and a fixed field set. Resolve every
catalog OID/attribute number through catalog joins into schema-qualified names,
ordered column names or the generated-object identities below. An unresolved,
ambiguous or out-of-scope reference rejects; zero catalog OIDs use a typed absent
value, never the string name of an object. No numeric OID, relfilenode, physical
size/location, statistics, transaction ID or live row enters the semantic digest.
Do not discard an unresolved object because it fails an inner join.

Application schemas are the five admitted names. Independently discover all
reserved `aervium_`-prefix schemas/objects, rather than selecting only the eighteen
expected table names. Reject extra namespaces, overloads or relation/type kinds.
Discover objects owned by the four application roles outside those schemas,
and explicit out-of-scope grants/defaults involving those roles; expected admitted
external authority is limited to the reviewed database/public-schema profile.
This is not an inventory of every trusted system function or every other user's
database. Standard system authority and the trusted DBA remain the separately
pinned native/ownership boundary; this descriptor does not defeat a malicious DBA.

Ordinary table/index/function/type/constraint names are exact, qualified identities.
Function/operator identities include ordered input types; overloads cannot collapse
to the same unqualified name. Column identities retain ordinal and name. SQL
identifiers are checked against the reviewed name bytes, not case-folded or trimmed.
The configured database name is verified by the existing held target guard and
then represented as a typed `target_database` identity; substituting this identity
cannot excuse a different authority/socket/database before that guard.

PostgreSQL-generated numeric names need relational identities:

- A table's composite row type is keyed by its exact table, with reciprocal
  `pg_class.reltype`/`pg_type.typrelid` linkage. Its array is keyed by that row type,
  with reciprocal array/element linkage. Do not accept an independent replacement.
- A TOAST table is keyed by its parent table's `reltoastrelid`; its index is keyed
  by that TOAST relation. Enumerate their attributes, owner, kind, persistence,
  index structure and internal dependency links. Preserve presence/absence;
  never infer that every table has TOAST or omit unexpected associated objects.
- A stock RI trigger is keyed by owning constraint, attached relation, referenced
  relation, event/timing/row bits and qualified RI function signature. Retain the
  complete record multiplicity and dependency/linkage. A numeric trigger name
  is private provenance, not a semantic key. Two triggers in the same slot are
  an error, not one deduplicated observation.
- Backing indexes and constraint names are retained as native named identities,
  with exact constraint/index/table cross-links. Their counts/names must be
  independently enumerated in the baseline, not guessed from eighteen tables.

Use [pg_depend](https://www.postgresql.org/docs/18/catalog-pg-depend.html) to record
the relevant normal/automatic/internal/extension relationship types for the
scoped objects. Preserve dependency direction, referenced column and object kind.
Do not strip an extension dependency or admit an application object merely because
an extension supplied it. Stock plpgsql/system objects are separately pinned;
arbitrary extension-created application objects remain forbidden. Dependency
closure stops at explicitly reviewed trusted system identities; cycles, unknown
edges or extra scoped objects cannot be hidden by traversal deduplication.

## Semantic record families

Each family below is mandatory, including empty denial inventories. The later
native profile must name each extracted field, its source/join and bound and
contain complete expected records. This table is a field-family contract, not
an executable query list or guessed installed inventory.

| Family | Required semantics |
| --- | --- |
| Schemas/database | Exact application/public schema identity and owner; target database owner, encoding/locale profile, connection permission, ACL representation and effective rights; no ordinary-role CREATE/TEMP or PUBLIC CONNECT/CREATE/TEMP; database/role setting overlays relevant to the admitted sessions. |
| Relations | Exact table/index/generated-internal inventory and ownership; kind, persistence, table/index access method, row-type/TOAST links, column count, CHECK count, RLS/forced-RLS, inheritance/partition/replica-identity flags, security/storage options and tablespace profile. Exclude physical identifiers/statistics. |
| Columns | Ordered names and builtin qualified types/typmods/dimensions; collation identity/profile, nullability, locality/inheritance, dropped/default/missing-value/identity/generated flags, storage/compression/options and column ACLs. Retain dropped slots for rejection; do not filter them away. No missing-value payload is read. |
| Constraints | Exact table/name/type; ordered constrained/referenced columns; referenced relation and backing index; CHECK definition; validated/enforced, immediate/nondeferrable, locality/inheritance/parent and period flags; MATCH SIMPLE, NO ACTION update/delete; all three ordered FK equality-operator arrays and absence of exclusion/delete-set-column behavior. Include PostgreSQL 18 NOT NULL catalog entries as well as column flags. |
| Indexes | Every explicit/backing/TOAST index and parent; method, key/included column order, attributes and expression slots; opclass/opfamily/input type, collation and per-key ordering/null flags; uniqueness/null-distinctness/primary/immediate/exclusion, valid/ready/live, replica-identity/cluster flags, predicate and expressions. No extra index, INCLUDE column or changed partial predicate. |
| Functions | Exact input/all-argument types, modes/names, result/set/variadic/transform/support identities; SQL language/owner/body, default/parsed-body presence, fixed configuration, security/strict/volatility/parallel/leakproof flags, cost/rows and ACLs. No unexpected overload, procedure or argument default. |
| Types/collations | Exact row/array/builtin references and ownership; type kind/category/defined/null/default/base/relation/element/array, typmod/dimensions, collation and trusted IO/subscript function identities; raw/effective row/array ACLs. Collation provider, deterministic flag, encoding, locale/rules and stored/actual version must match the reviewed profile; `C` cannot be replaced by a same-looking different provider. |
| Triggers/dependencies/denials | Exact stock RI trigger slots, enabled/internal/function/constraint links, event bits, deferral, argument/column/WHEN/transition-table absence and scoped dependency edges. Enumerate and reject extra rules, user triggers, policies, inheritance, partitions, defaults, views, sequences, domains, procedures and extension memberships. |
| Roles/membership | All four roles and exact super/createDB/createRole/replication/bypassRLS/inherit/login attributes, connection limit, validity/config overlays; every membership edge touching a protected role in either direction, resolved grantor/roles and admin/inherit/SET flags. No inbound or outbound membership, including predefined escalation. |
| ACL/defaults/effective rights | Explicit/default-derived schema/database/table/column/type/function ACL tuples, actual creator global/per-schema defaults and exact effective login/executor permissions and grant options. Include PUBLIC and owner semantics, generated row/array handling and removal of temporary CREATE rights. |

The tables are grounded in the pinned PostgreSQL 18 catalogs:
[pg_class](https://www.postgresql.org/docs/18/catalog-pg-class.html),
[pg_attribute](https://www.postgresql.org/docs/18/catalog-pg-attribute.html),
[pg_constraint](https://www.postgresql.org/docs/18/catalog-pg-constraint.html),
[pg_index](https://www.postgresql.org/docs/18/catalog-pg-index.html),
[pg_trigger](https://www.postgresql.org/docs/18/catalog-pg-trigger.html),
[pg_proc](https://www.postgresql.org/docs/18/catalog-pg-proc.html) and
[pg_type](https://www.postgresql.org/docs/18/catalog-pg-type.html).
The future extractor must qualify exact PostgreSQL 18.6 catalog behavior, not
assume a current-major documentation page is a captured native receipt.

Only admitted builtin column types are allowed. Resolve operator/opclass/method/
collation/function identities, retaining exact field semantics and ordered arrays.
Trusted builtin resolution is backed by native package provenance; a symbolic
name is not proof of privileged system catalog integrity. Keep CHECK definitions,
index predicates/expressions and other server deparses as exact bytes produced by
the pinned server with fixed settings and non-pretty deparse. No whitespace,
cast, parenthesis or ordering simplification may declare changed semantics equal.
Do not hash `pg_node_tree` text containing incidental OIDs, execute captured
expressions or compare deparse bytes directly with source CREATE bytes.
The reviewed native profile supplies the independent expected deparse.

## ACL representation and actual visibility

Expand ACL items with resolved grantor, tagged PUBLIC-or-role grantee, privilege
and grant-option fields. Sort the resulting tuples, reject duplicates/unresolved
roles, and preserve whether the underlying ACL is default/null or explicit,
including an explicit empty ACL. Where appropriate use PostgreSQL's object-class
default for a null ACL; do not treat null as an empty grant set or normalize a
redundant extra grant into equality. Creator global and per-schema defaults are
separate records, including unexpected object classes and namespace grants.
[pg_default_acl](https://www.postgresql.org/docs/18/catalog-pg-default-acl.html)
describes defaults for new objects; those records do not substitute for current
object ACLs. Owner implicit rights and each login/executor's effective rights are
compared independently using the pinned
[privilege inquiry functions](https://www.postgresql.org/docs/18/functions-info.html).

Effective table rights include SELECT, INSERT, DELETE, UPDATE, TRUNCATE,
REFERENCES, TRIGGER, MAINTAIN and grant options; column INSERT/SELECT/UPDATE/
REFERENCES and their grant options are separately enumerated. A table privilege
can confer column rights; testing only a column ACL string is insufficient.
Compare both roles' admitted column-UPDATE matrix, absence of whole-table UPDATE,
executor's two-relation authority and exact schema/database/function/type rights.
Rights inherited through PUBLIC, ownership or membership cannot disappear from
the effective observation. The runtime/migrator each observe their own actual
peer/session identity; an administrator's `SET ROLE` is not that receipt.

Explicit PUBLIC revocation on all eighteen row types remains required by the
qualified fixture. PostgreSQL resolves array privileges through the element type
in the [pinned ACL implementation](https://github.com/postgres/postgres/blob/REL_18_6/src/backend/catalog/aclchk.c).
Record raw array ACL representation and actual effective array/element rights;
null array ACLs do not independently grant PUBLIC USAGE. Do not invent an array
revocation rule that disagrees with the already qualified row-type correction.

The portable catalog families are collected as each actual peer login after
target/identity custody, with native visibility checked field by field. An
administrator-only successful query is not proof that product admission can
observe its required inputs. Permission errors, missing visibility, NULL from
failed resolution and partial results reject; no SECURITY DEFINER collector,
predefined administrator membership or broad catalog grant is added to solve it.

In particular, [pg_roles](https://www.postgresql.org/docs/18/view-pg-roles.html)
masks password material. Its password placeholder cannot prove NULL passwords.
Do not query or serialize password hashes, and do not grant pg_authid access.
The prior trusted disposable installer observation proves password absence for
that fixture candidate only. Continued peer-only authentication/source custody,
database/OS ownership and exact HBA/ident source admission belong to
[#108](https://github.com/gonz0w/aervium-core/issues/108) and
[#109](https://github.com/gonz0w/aervium-core/issues/109), with offline installer
validation in #111. Missing proof for that boundary prevents full runtime
admission even when the readable semantic descriptor matches.

## Canonical bytes and comparison

Use a versioned UTF-8 JSON descriptor with top-level `projection_contract: 1`,
`profile` and `families`. The reviewed profile fixes the exact family and field
allowlists. Unknown/missing keys or families reject. No data rows, credentials,
raw server errors, shadow password fields or dynamic recovery data are included.
Bodies/deparsed expressions are encoded as lowercase hex of their exact UTF-8
bytes; they are never re-evaluated. Semantic digests include those bytes.

Canonicalization is defined independently of a runtime JSON library:

- Object keys are ASCII and sorted by unsigned byte order; no duplicate key,
  insignificant whitespace, BOM or alternate key spelling is accepted.
- Integers use minimal decimal form, no plus, fraction, exponent or negative zero;
  flags are JSON booleans. Absence is JSON null, distinct from empty string/array.
- All strings in the canonical descriptor are ASCII. Names/enum/settings values
  use reviewed ASCII bytes; arbitrary UTF-8 expression/body bytes use hex.
  Escape quote/backslash and ASCII control bytes with JSON's short escapes for
  backspace/tab/LF/form-feed/CR, otherwise lowercase `\u00xx`. Do not HTML-escape
  ordinary ASCII. Hex is even-length lowercase, with no prefix/whitespace.
- Preserve semantic arrays in order: columns, FK operators/keys, arguments,
  index key/include order and configuration/search-path order. Sort set families
  by the canonical bytes of their symbolic key. Reject duplicate keys/tuples;
  do not silently deduplicate records or sort an ordered semantic array.
- Emit one terminal LF. SHA-256 covers exactly those bytes. Validate all records
  and expected counts/lengths before comparing digest; a matching digest field
  supplied by the observed database is never an acceptance result.

A later implementation must prove byte agreement across independent encoders
and both clean installations. Raw OIDs/generated numeric names belong only in
private linkage provenance, not canonical comparison. Same source hash/version
with changed ACL, body, flags or constraint rejects. Different reviewed profile,
missing bound or null baseline rejects before trying to adopt observed values.

## Bounded collection and lifetime

The baseline review supplies exact positive/zero row counts per family/query,
maximum field bytes, nested array cardinalities, record bytes and total descriptor
bytes. They are measured/reconciled against source and native objects, then
reviewed constants. This proposal invents no constraint/TOAST/RI counts or byte
ceilings. Until those constants and complete records are admitted, collection is
a disposable qualification activity and cannot authorize startup.

Each inventory query observes up to expected cardinality plus one, including
denial inventories with expected zero. The extra row is an overflow result,
never silently truncated. Before returning a field, enforce its reviewed byte
and array bounds; detect over-cap data rather than substring it. Require expected
keys as well as counts; equal-sized missing/extra substitutions still reject.
Avoid unbounded aggregation/pagination and data-bearing column reads. Client
stream/decoder/aggregate caps are independent of server query timeouts. A LIMIT
or output cap alone does not bound server scans, sort, deparse allocation or RSS;
native resource/deadline measurement remains required before runtime use.

Future runtime collection uses existing held configuration/key/process ownership,
exclusive writer/environment/database guards and one accounted connection per
actual role, sequentially. It cannot add a fifth connection or let queued work
hold a connection. It precedes private decryption/state use and listener bind.
Use fixed catalog-qualified queries/session settings and a coherent protected
transaction; verify effective fsync/full_page_writes/synchronous_commit and
role/database setting overlays. Do not let search_path shadow deparse resolution.

A repeatable snapshot alone does not fence later DDL or shared-role changes.
The exact table lock/snapshot ordering, lock scope, role/session lifetime and
pre-use revalidation protocol remain product work under
[#112](https://github.com/gonz0w/aervium-core/issues/112). They must address DDL
between discovery, locking, snapshot and protected use, including disappearance
or same-named replacement. A matching detached descriptor cannot be carried
forward as permission after custody/connection loss. Ordinary roles have no DDL;
the trusted DBA/native installation boundary is still required.

Use the existing five-second dependency/transaction-attempt bounds and explicit
operator wall deadlines; query/lock budgets do not restart the total deadline.
Cancellation/timeout is not confirmed worker exit. Retain connections/ownership/
private resources until confirmed cleanup, with terminal sticky failure if exit
is uncertain. Do not auto-repair schema, retry installation or weaken grants on
missing/changed/hidden results. No product locking/retry protocol is implemented
or qualified by this documentation.

## Follow-on review and remaining gates

After design admission, implement a bounded disposable extractor and independent
canonical comparison; qualify two fresh installations with different OIDs and
actual runtime/migrator visibility. Review the complete native profile, query/
field/count bounds, named drift cases, package/OS provenance and teardown before
embedding it. Split product startup/ownership integration into a reviewed #112
slice after #108/#109/#111 boundaries permit it.

Keep #110, #105–#109, #111–#119 and complete M01–M16/B/I/A/E/R/T acceptance
open as applicable. Specifications and evidence remain in Git; current status
and native blockers remain in GitHub. No runtime dependency, SQL/source change,
extra permission, workflow, VM/database execution or live service change is made.
AWS comparison and measured AMD64 performance remain deferred.

## First disposable collector slice proposal

The [protected-role collection proposal](catalog-role-slice-v1.md), under Core
#221/#110, refines the empty membership/settings and four-role initial profile
with safe query mapping. Its [RS01–RS09 Test Design](catalog-role-slice-test-design-v1.md)
remains planned. Positive memberships/settings are rejected without exposing
values; this partial artifact cannot stand in for the full ten-family native
profile, password/HBA/ident proof or startup permission.
