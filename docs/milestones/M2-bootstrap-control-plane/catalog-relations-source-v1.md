# Fixed relation and column extraction — qualification source v1

This continuation implements concrete relation/column queries for the admitted
[catalog projection](catalog-projection-contract-v1.md), under Core #110/#217.
It extends the [scope foundation](catalog-scope-source-v1.md); it is not a full
generated-object/index/constraint/type/collation/ACL profile, native baseline or
C13 admission protocol. No new database privilege, adapter, worker dialog,
connection, installed authority or runtime activation is added.

The private `collectRelationRecords(ctx,Session)` issues exactly two embedded
statements on the original prepared session/context. It never creates a new
deadline and never closes Session. Each returned Rows is synchronously closed,
including a Query error that also returns Rows. The outer collector owns Session
cleanup and cannot publish an artifact before all original work is joined.
Expired contexts, incomplete/unknown cleanup and late results return no records;
errors expose fixed categories only. Cancellation does not prove I/O interruption
or native cleanup, and an arbitrary adapter callback may remain blocked.

## Source identity and complete ordinary-column sets

[install.psql](schema-native-fixture-v1/install.psql) defines exactly18 ordinary
tables with156 ordered positive column slots. The boolean trust_binding.is_root
and both digit-bearing fields are included: certificate.der_sha256 and installation.source_inventory_sha256.
The fixed `relationColumnSource` literals copy names, builtin types, explicit
NOT NULL/primary-key nullability and explicit C versus implicit default collation
from those declarations. No SQL parser runs in the library. A separate test
fixture spells the source columns with SQL type names rather than the packed
PostgreSQL builtin-type expectations.

| Statement | Selected fields and independent source checks | Inclusive rows |
| --- | --- | --- |
| C00 | Every non-index relation in all five application namespaces; exact18 schema/name keys, owner storage_owner, ordinary/persistent r/p, heap method, exact source column count. Preserve native CHECK count, trigger-history flag, table ACL default/empty representation and optional TOAST presence. Reject RLS, forced RLS, shared/partition/subclass/rule flags, typed-table/rewrite/partition-bound/options/nondefault-tablespace state and changed replica identity. Verify reciprocal row/array links and a unique parent for any linked TOAST relation. |18 expected, LIMIT19. |
| C01 | Every positive pg_attribute slot on every non-index application relation, including dropped slots. Exact ordered156 schema/relation/ordinal/name/type/nullability/collation keys; no unresolved builtin/type/collation reference, typmod, dimensions, inheritance, dropped/default/missing/identity/generated/options/FDW state. Preserve column ACL default/empty representation. |156 expected, LIMIT157. |

The SQL deliberately does not filter kind=r or attisdropped=false: unsupported
relation kinds and dropped holes stay visible and reject. Expected keys and
ordinals are checked independently of counts, so a same-count substitution,
duplicate or missing slot cannot pass. Query order is irrelevant to set families;
the helper sorts tables by name and reconstructs each column array in ordinal
order without sorting away an altered ordinal/name binding.

C00 returns no raw catalog OID, relfilenode, physical size/location, statistics,
transaction IDs or data. Its row-type predicate requires exact parent name,
namespace, owner and reciprocal typrelid/reltype linkage. Its array predicate
requires parent typarray/element, namespace/owner and base-array kind/category.
TOAST names and counts are not guessed: a nonzero link must resolve to an ordinary
TOAST relation in pg_toast with the same owner/persistence and exactly one parent.
The descriptor captures presence, not a supplied numeric identity. Exact TOAST
columns/indexes/dependencies, extra associated objects and standalone type
properties remain separate required family work. These predicates alone do not
qualify a generated object.

C00's CHECK count and has_triggers flag are captured native metadata with strict
integer/boolean types; matching values are not proof of constraint or RI-trigger
semantics. CHECK count is restricted to the catalog int16 nonnegative range.
The relation replica identity is the ordinary-table default d, grounded in the
pinned relcache initialization; later changed DEFAULT/FULL/INDEX/NOTHING cannot
be normalized together. All18 tables declare a primary key and require has_index.
No physical storage path or WAL/tablespace provenance follows from the catalog's
default-tablespace marker.

C01 resolves bool/int2/int4/int8/bytea/text through pg_type and pg_namespace. All
typmods are -1 and dimensions0. Fixed-size numeric/boolean storage is p; bytea/text
storage is x. Compression must remain the default zero-byte selector. Locality
is true and inheritance count0. Flags reject a missing value without reading
attmissingval: only `IS NULL` is selected. Default/generated/identity fields are
absence predicates, never evaluated expressions. Column options and FDW options
must be null. Metadata on statistics targets is deliberately outside this semantic
projection, as statistics are excluded by the parent contract.

Nontext columns require zero collation and null resolved identity; source text
fields explicitly using C require pg_catalog.C. Description alone uses the
implicit pg_catalog.default identity. A nonzero unresolved collation is distinct
from zero and rejects. Provider/determinism/encoding/locale/rules/stored versus
actual version and trusted collation implementation still need the complete
types/collations extractor. Column ACL representation is captured, but effective
column/table permissions and grant options require the full ACL family.

## Record shape and bounded integration

Each returned relation map contains exactly the28 C00 fields and `columns`, an
ordered array of its C01 maps. Each column contains exactly26 declared fields.
`relationRecordValid` independently validates this entire shape and ordered
source binding when the outer comparator decodes an artifact; a matching name
or caller-supplied digest is insufficient. Integer cells must be int64 and null
is not silently converted to a valid boolean/string/integer.

The source-known18/156 sets and expected+1 SQL caps are not invented native
generated-object cardinalities. Any caller integrating these records must use a
reviewed finite descriptor budget large enough for the nested shape; the earlier
flat scope profile remains unchanged. No per-query budget renewal, pagination,
substring truncation or unbounded aggregate is introduced. The small parent-count
subquery observes up to two links. Server planning/catalog scans and joined work
remain unmeasured; output LIMIT does not establish time/RSS/resource acceptance.

The inspected `TestRelationPure` selection uses only literal public metadata and
fake synchronous sessions/rows. It tests all156 columns, independent ordering,
digit-bearing names, same-count substitutions/holes/overflow, unresolved links,
unsupported flags/types/collations, cleanup and original-context cancellation.
It executes no SQL, native source, child/worker, credentials or private crypto.

## Primary source and remaining acceptance

Mappings are checked against the exact PostgreSQL REL_18_6 sources:

- [pg_class.h](https://github.com/postgres/postgres/blob/REL_18_6/src/include/catalog/pg_class.h), [pg_attribute.h](https://github.com/postgres/postgres/blob/REL_18_6/src/include/catalog/pg_attribute.h) and [pg_type.h](https://github.com/postgres/postgres/blob/REL_18_6/src/include/catalog/pg_type.h) define relation/column fields and reciprocal references.
- [heap.c](https://github.com/postgres/postgres/blob/REL_18_6/src/backend/catalog/heap.c) retains positive slots, source flags and absent new-column payload/options; [relcache.c](https://github.com/postgres/postgres/blob/REL_18_6/src/backend/utils/cache/relcache.c) initializes ordinary replica identity.
- [regproc.c](https://github.com/postgres/postgres/blob/REL_18_6/src/backend/utils/adt/regproc.c) requires a single identifier for regnamespace input: the literal is pg_toast, while the cast type remains catalog-qualified.
- [char.c](https://github.com/postgres/postgres/blob/REL_18_6/src/backend/utils/adt/char.c) maps an empty input to the zero internal char, used only for fixed absence/default predicates.

Complete ten-family extraction/comparison, independently reviewed expected native
records, actual peer visibility, two installations with differing OIDs, field/
record/transport/server/RSS bounds, drift cases, C13 installed ownership protocol
and all real install/use/restart qualification remain open. Existing operational,
aggregate and publication holds remain unchanged; this source supplies no runtime
permission or native evidence.
