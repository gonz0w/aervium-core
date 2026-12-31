# Transporting the fresh attribute version

[Core #110](https://github.com/gonz0w/aervium-core/issues/110) design review
for the [fresh attribute rule](M2-attribute-version-controls-2026-12-28.md).
The current C01 boolean loses the value needed for the
[peer and installed comparisons](M2-peer-version-binding-2026-12-28.md).
For review, consider a bounded text field carrying the complete reserved
option after independently checking array shape. A signed bigint would
exclude part of the proposed range.

## Reader experiment

A temporary Go overlay on `c3f13795e67a3c6b76c3d2e86d03ada0983fb36f`
used one synthetic non-null column named `version_option`. The integer
case used OID 20 and a 20-byte limit with bare decimal digits. The text
case used OID 25 and a 30-byte limit with the ten-byte prefix
`pg_attver=` followed by those digits. The three paths agreed.

| Digits | Signed integer | Option text | Proposed semantic result |
| --- | --- | --- | --- |
| 1, 9223372036854775807 | Accepted | Preserved | Accept |
| 9223372036854775808, 18446744073709551615 | Rejected | Preserved | Accept |
| 18446744073709551616 | Rejected | Preserved | Reject overflow |
| 0 | Accepted | Preserved | Reject zero |
| 01 | Rejected | Preserved | Reject leading zero |

Each text reader also refused a 31-byte option with a one followed by
20 zeros. Width alone cannot establish validity. Apply the
[semantic checks](../../tools/tests/test_catalog_attribute_versions.py)
even when every byte survives decoding.

To reproduce in isolated package tests, use a one-column query spec
with a 157-row bound. Run each case through all three paths.

1. Give [fullWireRow](../../internal/catalogwire/full.go) a DataRow body
   with big-endian column count one, a four-byte length and the bytes.
2. Give [fullCells](../../internal/catalogworker/full.go) one JSON number
   or string with column-name mode off. Check exact text equality.
3. Check the [transaction projection](../../internal/databaseworker/transaction_frames.go)
   with SELECT and status T. Advance one intercepted raw row and call
   [catalogRows.Scan](../../internal/databaseworker/catalog_backend.go)
   with a pointer to an empty interface. Check exact text equality.

## Limits of the sizing result

Both modes of [FullQuerySpec](../../internal/catalogscope/source_queries.go)
at index 11 have 26 columns and a maximum DataRow body of 704 bytes,
including the count and length words. Replacing only the one-byte boolean
at zero-based field 19 with a 30-byte text field gives 733 bytes.
The existing per-query calculation gives (733 + 5) × 157 + 16384 =
132250 bytes. This fits the current per-query bounds. The calculation
does not cover cumulative worker output, JSON encoding, the owner pipe
or native timings.

Before selecting an element, prove a one-dimensional array with bounds
[1:1], exactly one non-null element and no other options. A first element
alone cannot prove that. Reject missing or malformed metadata. Review
whether invalid inputs can be refused before sending arbitrary option text
to the worker. Keep version values private and require positive original
cleanup. Review the changed projection, exact decoder widths, descriptor
semantics and build receipts together. No SQL, driver, installed profile
or admission rule changed. No database ran.

## Offline projection controls

The [test model](../../tools/tests/test_catalog_attribute_versions.py)
represents a proposed conditional expression at field 19. Keep the
original column row. Emit the original element only for a one-dimensional
[1:1] array with exactly one non-null value. Check the exact ASCII prefix
`pg_attver=` and one to twenty ASCII digits starting with a nonzero
digit. At twenty digits require byte order at or below
`18446744073709551615`. This bounds the emitted value to 11–30 bytes
without an integer cast. Every other case yields a null cell. The decoder
must reject null before comparison. Dropping a row, trimming the value
or silently selecting one of several options loses evidence.

The model substitutes an invalid array at each of 156 positions and
checks rejection even when element one still matches. It also checks
printable substitutions against the independent integer decoder.
The [private record model](M2-private-attribute-evidence-2026-12-31.md)
pins the sorted triples of qualified table, ordinal and column name as
compact JSON. Matching version vectors alone cannot reveal a coordinated
rename. The pin checks the encoder's reviewed input and cannot authenticate
a producer or prove the origin of received bytes.

This leaves SQL evaluation cost, collation, null handling in both actual
transports and native observations open. The model bounds successful
output only. The installed query still projects the boolean.
