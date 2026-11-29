# Fixed bookkeeping-function catalog source

This supplies the function-family collector missing from the admitted
[catalog projection](catalog-projection-contract-v1.md). It is disposable
qualification source, not an installed native baseline, product admission or a
new SQL privilege. The existing four-query protected-role worker and its wire
remain unchanged. No query, database, worker, credential or native process has
been executed by this source check.

## Fixed observations

The package-private `collectFunctionRecords` consumes the outer collector's SAME
prepared read-only snapshot, session and finite context. It never creates or
renews a deadline and never closes the Session. Each returned Rows is closed
exactly once, including a nonnil result returned with a query error. Row error,
late result or uncertain row cleanup returns no records; the original outer
collector still owns session/worker cleanup.

Three embedded immutable queries read only PostgreSQL catalog metadata:

| Query | Accepted rows | First overflow visible |
| --- | ---: | ---: |
| F00 function properties | 2 | 3 |
| F01 ordered argument identities | 15 | 16 |
| F02 resolved EXECUTE ACL tuples | 6 | 7 |

The scope includes reserved-prefix schemas or routine names and routines owned
by any of the four protected roles. Extra names, overloads, procedures and
unresolved required joins refuse. The only admitted functions are
`aervium_bookkeeping.reserve_attempt(bytea,bytea,bytea)` and
`aervium_bookkeeping.advance_time(bytea,bytea,int8,int4)`.
The accepted argument counts and identities derive from the checked-in
[bookkeeping declarations](bookkeeping-schema-v1.md) and
[fixture installation SQL](schema-native-fixture-v1/install.psql), not observed
native output. Both have four named TABLE outputs; unnamed inputs remain empty
strings, not NULL. Input `oidvector` is zero-based; all-argument, mode and name
arrays must be one-dimensional and one-based with exact lengths. The collector
preserves ordered positions and resolves each builtin type through LEFT JOINs;
a missing symbol cannot disappear through an inner join.

Require SQL language, the exact executor owner, normal-function kind, record/set
result, VOLATILE, STRICT, SECURITY DEFINER, PARALLEL UNSAFE and non-leakproof
flags. SQL's source-derived default cost is100 and set-result estimate is1000;
these are planner properties, never a bound on actual returned rows or resources.
Variadic and support OID0 are typed absence with NULL symbolic links; transforms,
default expressions, parsed SQL body and binary body must be NULL. Preserve
explicit ACL representation and deny grant options for both login roles. Exact
resolved tuples grant EXECUTE to the executor owner, runtime and migrator only,
with the executor as grantor and no PUBLIC or extra grantee.

The sole ordered configuration entry is exactly
`search_path=pg_catalog, pg_temp`. `prosrc` must match every AS-dollar-body byte
from the admitted SQL, including leading/trailing LF, indentation, predicates and
RETURNING list. The source uses no SQL parser, whitespace normalization,
`pg_get_functiondef` equivalence or stored-expression execution. These two SQL
functions use a string-literal body, so exact stored source comparison is distinct
from comparing deparsed CREATE syntax to handwritten DDL.

PostgreSQL18 documentation defines [pg_proc fields and array semantics](https://www.postgresql.org/docs/18/catalog-pg-proc.html)
and [CREATE FUNCTION defaults and string-literal bodies](https://www.postgresql.org/docs/18/sql-createfunction.html).
Pinned18.6 [function creation source](https://github.com/postgres/postgres/blob/REL_18_6/src/backend/commands/functioncmds.c)
remains the native implementation reference; current documentation is not an
observed18.6 installation receipt.

## Bounds and incomplete acceptance

Candidate engineering ceilings are4096 UTF8 source bytes (8192 lowercase hex),
The body projection first bounds raw source bytes, then independently bounds
converted UTF8 bytes before hex encoding, so a non-UTF8 database cannot expand
the output past that field ceiling. Additional ceilings are256 bytes for the sole configuration entry, exact fixed arrays/fields and the
row limits above. The semantic mapper rejects overflow before scanning its first
extra row and validates complete sets, duplicate ordinals and ACL tuples. These
are source ceilings, not measured native query/transport/RSS bounds. LIMIT does
not bound server scans, array unnesting, catalog evaluation or allocation. A
future native adapter must bound packets, fields and decoding independently.

Eight inspected `TestFunctionPure` selections use invented catalog rows and fake
synchronous streams only. They cover every scalar property changing, argument
modes/names/types/positions and NULL distinctions, all grant tuples, exact sets,
missing/duplicate/overflow observations, context cancellation, row errors before
and after close, uncertain cleanup and source/body/configuration order. They do
not connect to PostgreSQL or execute the function bodies. A passing fake record
is neither a complete catalog descriptor nor a native expectation profile.

Full relation/column/constraint/index/type/dependency/default/role families,
two-install comparison, measured native visibility/resources, installed C13
locking/pre-use continuity and final independent source/build bindings remain
separate. Native acceptance and command activation remain null/false; existing
operational, private-material, aggregate and publication holds are unchanged.
