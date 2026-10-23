# Selected PostgreSQL structure collection source v1

Status: source implementation for qualification under the admitted
[catalog projection contract](catalog-projection-contract-v1.md). This supplies
fixed extraction and independent source-shape validation, not an installed
baseline, installation authority or native acceptance. The original session,
transport, snapshot, lock and C13 owner remain the outer collector's responsibility.
No SQL, connection, expected digest, role or limit is supplied through this helper.

`collectStructureRecords` performs ten fixed read-only G00–G09 statements in the
original caller context. It never starts or renews a deadline and never closes
Session. Every returned Rows closes before the next query and before any result;
late row/close/context failure discards output with a fixed redacted error. The
outer collector must synchronously close its original Session before exposing a
result. `structureQuerySpecs` provides copied scalar framing metadata for the
fixed allowlist. SQL returns text, boolean, bigint or NULL, never OID vectors or
unresolved names hidden by inner joins. The mapper independently checks scalar
types, lengths, NULL meaning, field sets, ordered child rows and source cross-links.

| Query | Fixed records | Candidate successful cap / sentinel LIMIT |
| --- | --- | --- |
| G00 | constraint metadata | 512 / 513 |
| G01 | ordered constraint keys and three FK equality operators | 4096 / 4097 |
| G02 | ordinary and linked TOAST index metadata | 256 / 257 |
| G03 | ordered index keys, attributes, opclass/opfamily/input type/collation | 4096 / 4097 |
| G04 | one explicit TOAST presence record for each source table | 18 / 19 |
| G05 | linked TOAST positive attributes | 54 / 55 |
| G06 | RI trigger slots | 512 / 513 |
| G07 | outgoing scoped dependencies | 2048 / 2049 |
| G08 | incoming dependencies not already in G07 | 2048 / 2049 |
| G09 | unsupported-structure boolean only | exactly one / 1 |

These are qualification engineering ceilings. Each fixed response also fits the
existing 4097-row, 64-column and 16 MiB framing ceilings. They are not admitted
native row counts or server planning/allocation/time/RSS evidence. G00/G02 bound
raw and converted UTF-8 deparse text to 8192 bytes before hex return (16384 hex
bytes). NULL expression/predicate absence is separately represented; oversized
present expressions cannot masquerade as absence. Dependency symbols are at most
2048 bytes; ordinary identifiers retain PostgreSQL's 63-byte bound. No substring
truncation or paging can turn an incomplete set into success.

The six exact family keys are `constraints`, `indexes`, `generated`, `triggers`,
`dependencies`, `denials`. Constraint/index keys and generated columns are ordered
nested records. All family records sort by their symbolic keys after validation.
Empty nested columns are actual empty arrays, not nil containers rejected by the
canonical byte codec. `structureRecordsValid` applies equally to each artifact
before independent comparison; an observed hash never supplies its own baseline.

## Source semantics

The admitted [install.psql](schema-native-fixture-v1/install.psql) declares 70
primary/unique/foreign keys, 98 CHECKs and 142 not-null columns across 18 tables.
The metadata helper enumerates PostgreSQL 18 not-null constraints as well as the
separate attribute flags. Ordered primary/unique/foreign columns, referenced
relations/columns and all three equality-operator signatures are checked against
literal source templates. All are immediate, validated, enforced, local and
non-period constraints; FK actions are MATCH SIMPLE and NO ACTION. Domain,
parent, exclusion and delete-set-column extensions refuse. Native constraint
names remain exact identities; they are not guessed from naming conventions.
CHECK definition bytes and `no_inherit` metadata are preserved for independent
native comparison, not normalized or equated with handwritten CREATE text.

Every backing index must resolve to its constraint/table/ordered keys, with
reciprocal source identity. The two additional named unique indexes are
`aervium_identity.live_principal_name` on environment/account/kind/lower(name)
and partial `aervium_identity.live_session_slot` on environment/account/live_slot
where kind=4. Their exact non-pretty expression/predicate deparse bytes remain
native-profile work. The extractor checks the presence and source slot structure,
retains those bytes, and does not invent a native deparser oracle. All index flags,
key/include counts, key order/NULL bits, index attributes and type layout,
operator class/family/input type and collation are collected; unexpected INCLUDE,
ordering, invalid/not-ready/dead/exclusion/replica/cluster state refuses. Native
ordinary/backing index names remain qualified exact identities.

TOAST presence is observed independently per table, never inferred from having
variable-length columns. A linked table is keyed `toast:<qualified-parent>` and
its index `toast-index:<qualified-parent>`; numeric generated names never enter
the descriptor. Owner/kind/persistence/heap/namespace, unique parent, optional
features, ACL absence, three ordered attributes and the two-key unique primary
btree index are checked. The source-defined attributes are chunk_id/oid,
chunk_seq/int4, chunk_data/bytea, plain storage and no compression. Parent presence
and the essential internal dependency must agree. This does not adopt how many
of the 18 tables actually receive TOAST on a qualified installation.

Each admitted NO ACTION FK has exactly four internal enabled AFTER ROW slots:
check insert/update on the referencing table and noaction delete/update on the
referenced table, using the exact zero-argument pg_catalog RI function. Slot keys
include owning constraint, both relations, function and event bits. Duplicate
slots refuse; numeric trigger names cannot collapse multiplicity. The source
contains 29 FKs and therefore 116 such slots. Args/column restrictions/WHEN,
transition tables, deferral and parent-trigger extensions refuse.

Dependency direction, endpoint kind, referenced column and n/a/i relationship
are preserved. The SQL resolves ordinary objects, generated row/array types,
TOAST/index relations, constraints, function signatures and RI slots relationally.
Unresolved or outside endpoints survive as NULL and refuse. Extension/partition
or unknown dependency kinds refuse rather than disappear. Incoming edges outside
the scoped map are also queried and cannot hide behind an outgoing-only traversal.
Essential row→table, array→row, backing-index→constraint, TOAST→parent and
RI-trigger→constraint internal edges are independently demanded, and scoped cycles
refuse. Trusted endpoint resolution stops at qualified pg_catalog type, function,
operator, collation, opclass/opfamily, pg_catalog/pg_toast namespace and fixed
sql/internal/c language identities. Their observed names/signatures are metadata
for independent comparison, not permission to trust arbitrary observed native
objects. Other system/shared ownership and effective authority are separate
families and the independently pinned DBA/system provenance boundary.

G09 returns only a boolean, never out-of-scope names: rules, RLS policies,
defaults, inheritance/partitioning, unsupported app relation/type/procedure kinds
and constraint extension membership refuse. The complete collector must also
combine reserved-scope discovery, role, type/collation, ACL/default and effective
rights families. This helper does not claim those families by itself.

## Pinned primary definitions and limits of evidence

Field mappings use PostgreSQL REL_18_6 primary sources:

- [pg_constraint.h](https://github.com/postgres/postgres/blob/REL_18_6/src/include/catalog/pg_constraint.h), including enforced/period, NN and three FK operator arrays.
- [pg_index.h](https://github.com/postgres/postgres/blob/REL_18_6/src/include/catalog/pg_index.h) and [index.c](https://github.com/postgres/postgres/blob/REL_18_6/src/backend/catalog/index.c), including ordered vectors, copied index attributes and backing-index internal dependency.
- [pg_trigger.h](https://github.com/postgres/postgres/blob/REL_18_6/src/include/catalog/pg_trigger.h) and [tablecmds.c](https://github.com/postgres/postgres/blob/REL_18_6/src/backend/commands/tablecmds.c), including RI slot bit assignments and NO ACTION functions.
- [toasting.c](https://github.com/postgres/postgres/blob/REL_18_6/src/backend/catalog/toasting.c), including the three attributes, two index keys and parent dependency; [pg_type.c](https://github.com/postgres/postgres/blob/REL_18_6/src/backend/catalog/pg_type.c) supplies row/array internal dependency direction.
- [pg_depend.h](https://github.com/postgres/postgres/blob/REL_18_6/src/include/catalog/pg_depend.h) and [dependency.h](https://github.com/postgres/postgres/blob/REL_18_6/src/include/catalog/dependency.h), preserving endpoint/subobject direction and dependency types.

Selected `^TestStructurePure` tests use invented public metadata and fake Rows.
They cover complete source-shaped keys, NULLs, same-count substitutions, ordered
operators, mandatory dependencies, cycles, duplicate slots, TOAST, canonical empty
arrays, sentinel overflow, cancellation, malformed cells, orphans and cleanup.
They execute no SQL, filesystem fixture, process, native collector, credentials or
crypto. No actual PostgreSQL parser/result/permissions or independent fresh-install
counts/deparse bytes have been qualified by these tests. Native baseline remains
NULL and product activation remains disabled. Historical receipts and all current
operational/aggregate/publication holds remain unchanged.
