# Attribute version framing controls

[Core #110](https://github.com/gonz0w/aervium-core/issues/110) review of
the [bounded text proposal](M2-attribute-scalar-review-2026-12-29.md).
The per-row size calculation does not include JSON framing. These checks
measure the existing worker-to-owner format using only invented data.

## Portable stream experiment

Two temporary Go overlays on `867b5f8e3870140d2df6f0ef70d6cbc42b85f435`
replayed the [invented rows](../../internal/databaseworker/testdata/catalog-invented-public.json)
through [FullArrival](../../internal/catalogworker/full_arrival.go).
All byte counts include terminal line feeds.

| Input | Frames | Total bytes | Largest frame | Largest C01 frame |
| --- | ---: | ---: | ---: | ---: |
| Existing boolean | 5883 | 869275 | 1059 | 386 |
| Maximum version text | 5883 | 873647 | 1059 | 390 |

The 4372 extra bytes are four bytes for the longer column name and
156 × 28 bytes to replace `true` with a quoted 30-byte string. The largest
C01 frame in this fixture is the column list. Both streams fit the current
[frame count, frame size and cumulative limits](../../internal/catalogworker/full.go).
Each parser refused the other representation at all 156 positions.

To reproduce in a temporary test inside `catalogworker`:

1. Require the invented fixture notice. Decode the rows with `UseNumber`
   and convert integer tokens to int64. Keep all 36 result sets, including
   empty ones. Use [catalogbytes.Encode](../../internal/catalogbytes/bytes.go)
   with `fullFrameLimits` for each frame. Follow the
   [worker output order](../../tools/qualification/catalog-role-worker/internal/rolebackend/full.go)
   with profile 2 and invented backend PID 2147483647.
2. Feed ready, commit each `FullCommand`, then feed columns, each row and
   end. Commit close, feed closed, require clean EOF, complete state and
   exact remaining byte count. Require byte-for-byte delivery per frame.
3. Repeat with a test-only detached qualification spec at index 11.
   Change field 19 alone to non-null `version_option`, OID 25, width 30.
   Replace each true cell with `pg_attver=18446744073709551615`.
   Exercise `parseFull` separately with both row forms at each position.

## Type fidelity

The [offline semantic model](../../tools/tests/test_catalog_attribute_versions.py)
previously accepted `True` or `1.0` in place of integer one in a column
ordinal or either array bound. Python compares those values as equal
even inside tuples and sets. The model now requires exact integer types
before accepting the metadata. Run
`.tools/venv/bin/python3 -B -m unittest tools.tests.test_catalog_attribute_versions`.

These checks do not exercise SQL, the production writer, a native driver,
private owner-to-root transport, resource timing or installation. The
invented stream is one example, not a worst-case bound. The existing
boolean contract still applies. No profile or acceptance limit changed.
