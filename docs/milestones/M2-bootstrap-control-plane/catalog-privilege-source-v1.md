# Catalog type, collation and privilege source v1

This continuation implements the type/collation and ACL/default/effective-right
families in the admitted [catalog projection contract](catalog-projection-contract-v1.md).
It is source for the fixed collector, not a captured native profile, privilege
grant, installation command or product activation. The disposable
[schema fixture](schema-native-fixture-v1/install.psql) supplies the independent
source grant matrix; it is not a product installer.

`collectPrivilegeRecords` uses the original context and Session. Every Rows is
closed before another query; query, iteration, post-close or cancellation failure
returns no family set. It never closes the Session or creates/renews a deadline.
The outer collector retains session custody and emits only after actual cleanup.
`privilegeRecordsValid` also checks detached artifact inputs; a digest never
substitutes for semantic validation. Fixed `privilegeQuerySpecs` supplies existing
scalar framing, not a dynamic SQL facility. No array, OID or raw catalog address
is emitted. SQL reads catalog metadata only, never application records/passwords.

## Fixed statements and fields

Every positive query returns its exact source-derived cardinality plus one;
extra/missing/duplicate/substituted keys reject. The cardinalities below follow
explicit installation statements and the already independently reconciled 156
columns. They invent no TOAST/index/RI native counts.

| SQL | Family | Source cardinality | Captured semantics |
| --- | --- | ---: | --- |
| p00 | types | 44 | 18 row types, 18 arrays linked through row `typarray` and array `typelem`, eight referenced builtins; owner, kind/category/preference/defined, length/by-value/alignment/storage/delimiter, null/typmod/dimensions, typed absent-or-resolved base/relation/element/array/collation links, both default absences and raw ACL null/empty flags |
| p01 | type_functions | 352 | eight fixed use identities per type: input/output/receive/send/modifier input/output/analyze/subscript; typed absence, function namespace/name, exact ordered qualified input-type signature/arity/resolution, separate bounded identity-argument deparse hex, result namespace/name, function kind and security-definer flag |
| p02 | collations | 2 | `pg_catalog.C` and `default` applicable to the database encoding; owner/provider/determinism/encoding, null-or-exact UTF-8 locale/rules/stored-version/actual-version bytes |
| p03 | acl_objects | 219 | database, six schemas, 18 tables, 156 columns, 36 row/array types and two functions; owner and raw ACL null versus explicit empty flags |
| p04 | acl_entries | 344 | exact default-expanded or explicit grantor/tagged-PUBLIC-or-role/privilege/grant-option tuples for those objects |
| p05 | table_rights | 576 | all eight table privileges and grant options for runtime, migrator, storage owner and bookkeeping executor on 18 relations |
| p06 | column_rights | 2496 | INSERT/SELECT/UPDATE/REFERENCES and grant options for the four roles on every column, including table-conferred rights |
| p07 | object_rights | 212 | exact database/schema/function/row/array privileges and grant options for the four roles |
| p08 | defaults | 4 | actual creator-global function/type defaults for both NOLOGIN creators; namespace-zero is typed absent, distinct from per-schema defaults |
| p09 | default_entries | 4 | exact creator-owned EXECUTE/USAGE tuples with no PUBLIC/extra grant or grant option |
| p10 | outside_grants | 0 | shared ACL/init-ACL/policy role dependencies touching a protected role outside admitted objects; returns a denial boolean only |

The builtin type roots are `bool`, `int2`, `int4`, `int8`, `bytea`, `text` and
`record` and `oid`, including the two bookkeeping function results and generated
TOAST chunk identifiers. Generated row/array
names are represented by the originating qualified table, never incidental
numeric/generated names. Additional application-namespace types or collations
are included as overflow/refusal inputs, not silently excluded. Type IO argument
deparses are bytes from the fixed search-path server, not evaluated expressions.
Trusted builtin resolution still requires the admitted native package provenance.
Other generated/dependency families are collected separately by the cohesive
collector; this helper alone does not claim full installed admission.

## Independent rights and default semantics

The fixed matrix retains owner implicit grant options and all executor rights;
neither login has whole-table UPDATE, MAINTAIN/TRIGGER/REFERENCES/TRUNCATE or
any grant option. The executor has only bookkeeping schema USAGE, SELECT on its
two tables and their exact attempts/time column updates, plus its own two
functions. Both logins have CONNECT but no temporary or final CREATE authority;
storage owner's temporary database CREATE and executor's temporary schema CREATE
must be absent. Column INSERT/SELECT inherited from table privileges is checked
separately from explicit column UPDATE ACLs.

PUBLIC and owner tuples are explicit. NULL ACLs use the correct PostgreSQL
object-class hard-wired defaults, not current `pg_default_acl`. A NULL column ACL
has no explicit column grants. Every row type explicitly revokes PUBLIC USAGE;
the logins receive no type-USAGE grant. PostgreSQL resolves array privileges
through the element type: a raw NULL array ACL expands a PUBLIC USAGE tuple but
does not independently grant a login effective array USAGE. No direct array
revocation or normalization is invented.

Creator global and per-schema defaults remain distinct. The installed SQL's four
global function/type default records retain only creator EXECUTE/USAGE. Any extra
namespace, object class, protected grantee/grantor, PUBLIC tuple or altered owner
refuses. Shared role-dependency denial covers other databases and outside object
classes without returning names/private values. Ownership and membership denial
remain independently collected by their existing families.

## Bounds, tests and remaining gates

Fields are scalar text/bool/int8; names are at most 63 bytes, numeric wire values
20 bytes, qualified input signature at most 2048 ASCII bytes (at most 16 fully resolved ordered arguments), identity-argument UTF-8 at most 1024 bytes (2048 hex), and each collation
field at most 4096 UTF-8 bytes (8192 hex). The SQL checks raw and converted lengths
before returning variable UTF-8 fields; NULL/over-cap conversion rejects rather
than truncates. These are candidate engineering limits, not measured native
memory/time acceptance. A query LIMIT does not bound server scan/deparse work.
The largest family is 2496 column-right observations; fixed framing remains under
existing 4097 rows, 64 columns, 540672 bytes/row and 16 MiB/query ceilings.

`^TestPrivilegePure` uses invented public metadata and synchronous fake Rows only.
It covers complete/source matrix shapes, extra rights, grant options, global vs
namespace defaults, typed absence, collation drift, missing/extra/duplicate
families, original-context cleanup/cancellation and fixed scalar framing. It
neither creates credentials nor runs SQL, a worker, native adapter or crypto.
Exact native field visibility, two-clean-install byte agreement, full collected
profile review, C13 continuity/locking, native cleanup/resource qualification and
product activation remain open. No existing native hold is waived.

Primary semantics: PostgreSQL 18 [pg_type](https://www.postgresql.org/docs/18/catalog-pg-type.html),
[pg_collation](https://www.postgresql.org/docs/18/catalog-pg-collation.html),
[pg_default_acl](https://www.postgresql.org/docs/18/catalog-pg-default-acl.html),
[pinned type ACL implementation](https://github.com/postgres/postgres/blob/REL_18_6/src/backend/catalog/aclchk.c)
and [pinned ACL defaults](https://github.com/postgres/postgres/blob/REL_18_6/src/backend/utils/adt/acl.c).
