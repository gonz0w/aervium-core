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

## Raw row conversion and delivery

A second offline experiment on `87dfec9703dc4eef505b9ea214b1bb5ddeded461`
checked both sides of the conversion using the same invented fixture
and detached spec change. These are separate replays. No driver connected
the two paths.

| Stream | Frames | Boolean bytes | Text bytes | Increase |
| --- | ---: | ---: | ---: | ---: |
| Synthetic server responses | 6044 | 792170 | 796698 | 4528 |
| Worker output | 5883 | 869275 | 873647 | 4372 |

The wire increases by 29 bytes per changed field plus four bytes for
the name. The JSON increase is one byte less per field because the
original boolean takes four bytes in JSON and one on the wire, while
the version string gains two quote characters in JSON. Neither count
includes the private owner-to-root result.

To repeat, use [prepare](../../tools/catalog-role-worker.py) in fresh
temporary directories. Run the following package tests with overlays
for each representation. Convert booleans to single-byte t or f, preserve
nulls, encode integers as decimal and use the original string bytes.

1. In [catalogwire](../../internal/catalogwire/full_test.go), start from
   the full response fixture. Leave phase zero empty as in the fixture.
   For each positive phase insert the corresponding length-prefixed
   DataRows and correct SELECT count. Require exact delivery and completion
   through `NewFullReader`. These are invented protocol frames, including
   the control responses. They do not prove a successful SQL session.
2. In [rolebackend](../../tools/qualification/catalog-role-worker/internal/rolebackend/full.go),
   pass each row through `fullConvert` and use `fullOutput.emit` for the
   complete worker sequence. Feed every emitted frame to `FullArrival`
   with the command boundaries described above. Require exact delivery,
   clean EOF and byte accounting. Both totals matched the earlier replay.
   The first temporary test build had a duplicate helper name. Renaming
   only that test helper allowed both builds to complete.

At every text position the converter rejected null, a 31-byte option
and a newline, but accepted a single printable t. A legacy boolean field
description would still be a type mismatch. The raw t case supplies
bytes under the proposed text description and shows why a semantic
check remains necessary.

The portable model rejects legacy booleans and their short and long
text spellings. It also substitutes every other printable ASCII byte
at every position of the maximum option. Of 2820 substitutions, 2641
have invalid spelling, 93 overflow and 86 produce another valid number.
All rows receive the same value so table disagreement cannot mask a
missing validation step. This exercise covers scalar validation only.

## Qualification null and type controls

Run `sh tools/go.sh test ./internal/catalogwire ./internal/catalogworker -run '^TestFullQualificationPureAttribute' -count=1`.
These tests use detached specifications for the proposed text field.
The [wire test](../../internal/catalogwire/full_test.go) isolates a
single length-prefixed cell. The [worker test](../../internal/catalogworker/full_test.go)
places the field between nullable booleans and checks the returned row.

Both helpers reject null for a non-null field, accept the nullable
control, and refuse overlong text, a final newline and a full-width digit.
The worker also rejects a JSON boolean or number in place of text and
returns no partial row. The wire helper rejects a truncated length-delimited
value and trailing bytes, including after a nullable null.

Both accept printable text such as `t` and `pg_attver=18446744073709551616`.
Neither value is a valid option. The
[installed scanner](M2-installed-attribute-frames-2026-12-30.md) can also
preserve a newline. Apply the same exact spelling and range check after
conversion on either path. These tests exercise individual helpers without
changing the query, generating a native profile or establishing custody.
