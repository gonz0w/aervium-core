# Installed attribute framing and text validation

[Core #110](https://github.com/gonz0w/aervium-core/issues/110) and
[Core #111](https://github.com/gonz0w/aervium-core/issues/111) need the
same version semantics on the qualification and installed paths.
The [qualification replay](M2-attribute-frame-controls-2026-12-29.md)
used printable worker cells. The installed scanner converts bounded text
directly to a string. A shared semantic check must reject invalid spelling
before comparing numbers, even when the transport accepted the bytes.

## Installed response replay

A temporary package test on `f0c27c32fbaaee1efc275b9a2f636cb71c91cca2`
used the [invented fixture](../../internal/databaseworker/catalog_source_test.go)
and [transaction response reader](../../internal/databaseworker/transaction_frames.go).
Select the installed C01 query at index 11. Retain its original compiled
projection and independently copy its 26 columns. Change only field 19
in the copy to non-null `version_option`, text OID 25, width 30.

Use the test helpers to concatenate a RowDescription, 156 DataRows,
a SELECT 156 completion and a transaction-active ReadyForQuery. Encode
each field length in network order and retain nulls. Read the full
response through a prepared reader and require exact delivery and
completion. In the second case replace each true option flag with
`pg_attver=18446744073709551615`.

| Synthetic response | Description bytes | Total bytes |
| --- | ---: | ---: |
| Original boolean | 778 | 30151 |
| Proposed text | 782 | 34679 |

The 4528-byte difference agrees with the qualification replay. This
counts one invented result with message headers. It excludes connection
startup, SQL requests, other queries and cleanup.

* Submit the opposite description to both readers. Then change only the
  proposed field name, OID or format in separate cases. All five cases
  delivered zero bytes.
* Substitute null or a 31-byte value in the first or last proposed row.
  Each case delivered the exact valid prefix and no part of the rejected
  frame. A second read and another prepare failed in all nine refusals.

## Where the semantic check matters

Separately, pass intercepted raw rows through
[catalogRows.Scan](../../internal/databaseworker/catalog_backend.go)
with a detached text specification. At all 156 positions, the scanner
preserved a single t, the maximum option above,
the next integer above that maximum with the same prefix, and
`pg_attver=1` followed by a newline. Only the maximum option in that
set meets the proposed rule. Do not trim, normalize or parse a prefix.

Run `.tools/venv/bin/python3 -B -m unittest tools.tests.test_catalog_attribute_versions`.
The installed text cases insert 37 different characters at each of the
12 boundaries of `pg_attver=1`. Every example fits within 30 UTF-8 bytes.
Each must fail on spelling before table comparison. The synthetic inputs
include NUL to exercise the model without assuming a server could persist it.

The reader and scanner tests used independent inputs. No real driver,
SQL, guest, account or installed session ran. The detached text projection
is a sizing and validation experiment only. The current boolean query,
compiled profile and admission decision remain unchanged.

## Refusing a null projection without partial assignment

The [query builder](../../internal/catalogscope/source_queries.go)
initializes each column with `Nullable: true`. This includes the current
C01 boolean in both query modes. The current
[relation validator](../../internal/catalogscope/relations.go) requires
the flag to be true. A future [conditional text projection](M2-attribute-scalar-review-2026-12-29.md)
must explicitly mark field 19 non-null in both modes for the proposed
early refusal. Changing the name, OID and width alone would pass a null
cell to the next layer. Keep the nullability of unrelated fields intact.

Run `sh tools/go.sh test ./internal/databaseworker -run '^TestCatalogInstalledPureAttributeProjectionRefusal$' -count=1`.
The scanner test uses raw rows and a copied specification. It bypasses
description matching. Each rejected row must leave all 26 destinations
untouched, including the 19 preceding the invalid cell.

### Paired offline replay on 5b43bf6

The first temporary probe stopped at its incorrect assumption that
the boolean specification already rejected nulls. For the corrected
probe copy the columns returned by `FullQuerySpec(11, installed)` in
each mode. Apply the field 19 change above and vary only its nullability
for the nullable control. Feed the same invented raw cells separately to
[catalogRows.Scan](../../internal/databaseworker/catalog_backend.go)
and [fullConvert](../../tools/qualification/catalog-role-worker/internal/rolebackend/full.go)
in a temporary copy of the qualification module.

| Input at each of 156 positions | Installed scanner | Qualification converter |
| --- | --- | --- |
| Null, non-null field | No destination changed | No returned row |
| Null, nullable control | Null | Null |
| Prefix followed by 1 and twenty zeroes | No destination changed | No returned row |
| Canonical option per table | Original text | Original text |
| Prefix followed by 18446744073709551616 | Original text | Original text |

Assign each table the maximum unsigned 64-bit value minus its zero-based
index in sorted qualified name order. Compare the converted 26-cell rows
against the projected fixture, preserving types and nulls. Both matched
exactly. Reconstruct the qualified table, ordinal and column keys, wrap
the returned option in a synthetic singleton array and apply the
[private frame model](M2-private-attribute-evidence-2026-12-31.md).
The two vectors agreed. The overflow control shows why semantic validation
must still precede framing.

These are two conversions of the same invented data. They cannot prove
array bounds on the server, independent peer observations, session
custody, rollback or cleanup. No database or native worker ran.
