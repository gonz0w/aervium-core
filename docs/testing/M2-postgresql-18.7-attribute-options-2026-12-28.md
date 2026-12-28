# PostgreSQL 18.7 fresh table compatibility

[Core #110](https://github.com/gonz0w/aervium-core/issues/110) needs a
decision on the [C01 contract](../milestones/M2-bootstrap-control-plane/catalog-relations-source-v1.md)
before full catalog collection. Updating package digests and server version
checks alone would still leave a predictable refusal. On the ordinary fresh
creation path in the locked 18.7 source, PostgreSQL writes a version option
to each user column. [C01](../../internal/catalogscope/queries/c01.sql)
requires null options. Keep collection disabled.

## Why fresh installation matters

This narrows the [earlier runtime review](M2-catalog-runtime-review-2026-12-27.md).
The [installer](../../internal/statecontrol/schema_install.sql) creates 18
ordinary tables. It does not perform a binary upgrade. The versioning path
runs during creation even without a later column change.

These locations are relative to the archive in the
[18.7 source lock](../milestones/M2-bootstrap-control-plane/dependency-postgresql-18.7-source-lock.json).
The retained 23,155,657-byte archive matched its SHA-256.

1. In `src/backend/catalog/catalog.c` lines 204–238,
   `HasVersionedAttributes` requires a row type and an object ID at or
   above the unpinned threshold. Ordinary user tables meet the kind test
   in `src/include/catalog/pg_class.h` lines 237–243.
2. In `src/backend/catalog/heap.c` lines 1756–1767 the normal creation
   path obtains one version for the relation. Lines 1062–1065 derive it
   from the write-ahead log insertion position. Lines 896–907 assign
   the same non-null option to each column for a valid version. Lines
   818–819 copy its value and null flag into the catalog tuple.
3. In `src/include/catalog/pg_attribute.h` line 239 the reserved name is
   `pg_attver`. In `src/backend/access/common/reloptions.c` lines 1462–1484
   the valid version becomes unsigned decimal text. Line 1329 forms the
   name and value pair. This position can differ across installations.
4. The [relation validator](../../internal/catalogscope/relations.go)
   requires `no_options` to be true. The current boolean projection loses
   the distinction between this reserved value and an arbitrary option.

Do not generalize the table case to [index attributes](../../internal/catalogscope/queries/g03.sql)
or [TOAST columns](../../internal/catalogscope/queries/g05.sql).
Neither kind passes the row-type test. The index path separately supplies
attribute options in `src/backend/catalog/index.c` lines 512–549.
`src/backend/catalog/toasting.c` lines 247–267 select the TOAST kind.
Preserve their existing checks and independently verify their stored rows.

## Offline controls

All four selected Ports inputs matched the lock. The retained PostgreSQL
18 server port's three patch files target two Makefiles and the sample
configuration. The [descriptor receipt](../milestones/M2-bootstrap-control-plane/dependency-fd-runtime-receipt-2026-11-29.json)
matched both the 4,682,047-byte server package and its 9,769,744-byte
postgres executable. The executable contains the reserved name. This
static check cannot establish a stored value or a live session result.

A temporary host Go overlay on signed tree at
`3d832a1c7660ca7e5655cf2b9314eeca5e8d795b` exercised
`collectRelationRecords` under the race detector. Start each case with
a new [relation fixture](../../internal/catalogscope/relations_test.go).
Change only the projected `no_options` flag, with a live one-second context.

| Input | Cases | Result |
| --- | ---: | --- |
| Unchanged fixture before and after | 2 | 18 relations returned each time |
| One false flag, each of 156 positions | 156 | Observation error and no records |
| All flags false | 1 | Observation error and no records |

No SQL, package code, guest or database ran. The tests exercise the consumer
of projected values. They cannot establish the actual output of C01.

## Decision needed before implementation

Review a separate fresh-install rule for 18.7. Require independent proof
of exactly one reserved option per ordinary column, a canonical nonzero
unsigned 64-bit decimal value and agreement within each newly created
table. Reject missing, duplicate, mixed, malformed and additional options.
Require consistent observations from both peers on the same installation.
Do not assume a globally unique value per table or require equal log
positions across different installations. Resolve how to verify the
per-table comparison before projecting a stable catalog result. Keep
the legacy contract separate and reject a mixed profile.

Before adoption, review the projection, consumer, fixtures and build
receipts together. Require both independent fresh installations and the
[existing custody checks](../milestones/M2-bootstrap-control-plane/catalog-installed-fixture-custody-v1.md).
No change to the manifest, runtime selection or admission follows here.
