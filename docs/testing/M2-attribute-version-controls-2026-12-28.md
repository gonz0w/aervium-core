# Fresh table version checks for design review

[Core #110](https://github.com/gonz0w/aervium-core/issues/110) needs to
distinguish PostgreSQL's [reserved attribute version](M2-postgresql-18.7-attribute-options-2026-12-28.md)
from other column options. This [test-only model](../../tools/tests/test_catalog_attribute_versions.py)
exercises a proposed rule for fresh ordinary tables on 18.7. The existing
[C01 contract](../milestones/M2-bootstrap-control-plane/catalog-relations-source-v1.md)
still requires null options. No query, accepted profile or result format changes.

## Three comparisons

1. **Within a table**, require the same version on every expected column.
   The model reads the reviewed installer declarations, using their fixed
   formatting to recover 156 keys across 18 tables. Each key includes
   schema-qualified table name, positive ordinal and column name. Require
   every key once regardless of row order. Each options array must have
   one dimension with bounds `[1:1]` and a single non-null ASCII string of the form
   `pg_attver=N`. Require minimal unsigned decimal from 1 through
   18446744073709551615. No other option may be present.
2. **Within an installation**, compare the two complete private maps by
   table name. Equal sets of version numbers can hide a swap. Neither a
   successful local check nor two equal boolean flags prove peer agreement.
   Version numbers need not be unique across tables.
3. **Across installations**, validate both peer pairs independently. Log
   positions can differ on the second installation. Exclude the numbers from stable comparison only after each
   pair passes. All remaining catalog and custody checks still apply.

## Reproduction and limits

Run `.tools/venv/bin/python3 -B -m unittest tools.tests.test_catalog_attribute_versions`
from the repository root. Inputs are invented. The tests cover both ends
of the numeric range, reversed peer order, equal versions across tables,
one-column drift and repeated keys at every position, whole-table peer
drift on each table, swapped versions, incomplete inventories, unexpected
keys, malformed arrays, extra options and invalid decimal forms. Temporary
mutations that ignored duplicate columns, array bounds, overflow or
per-table agreement each failed. Comparing just the sorted version values
also failed.

The [host reader](../../tools/catalog-collection.py) receives candidate
descriptors. Today's C01 boolean cannot reconstruct a version map.
Before implementation, review how the original controller could compare
private per-peer evidence bound to the same owned installation and the
corresponding complete candidate before releasing either result. A separate
connection or a later query cannot prove what the original peers read.
Require failure on missing visibility, malformed metadata, disagreement,
timeout or uncertain cleanup. Keep raw log positions out of public results.

A design change must account for the wire representation, array dimensions
and lower bounds, decoder and resource limits, and independent peer
visibility. Keep the existing index, TOAST and foreign-data option rules.
The model contains no wire decoder or connection and proves no native
observation. Two actual fresh installations, the reviewed runtime and
[operator comparison](M2-operator-protocol.md) are still required.
