# Comparing private table versions before public catalog output

[Core #110](https://github.com/gonz0w/aervium-core/issues/110) needs both
original observations to detect table version drift. This offline proposal
continues the [peer binding review](M2-peer-version-binding-2026-12-28.md).
It leaves the [current owner contract](../milestones/M2-bootstrap-control-plane/catalog-full-peer-entry-source-v1.md)
and [installed checks](M2-installed-attribute-frames-2026-12-30.md) unchanged.

## One bounded record per original owner

The [test model](../../tools/tests/test_catalog_attribute_versions.py)
validates all 156 column keys first. It orders the resulting 18 versions
by ascending ASCII schema-qualified table name from the reviewed installer.
This order belongs to the proposed profile. A changed table inventory
requires a new profile decision, even if the count stays fixed.

| Offset | Width in bytes | Contents |
| ---: | ---: | --- |
| 0 | 4 | Literal ASCII `AV01` for this experiment |
| 4 | 1 | Runtime 0 or migrator 1 |
| 5 | 4 | Unsigned big-endian descriptor length, including final LF |
| 9 | 144 | 18 nonzero unsigned big-endian 64-bit versions |
| 153 | Variable | Exactly one complete public descriptor |

Keep the existing 4,194,304-byte owner limit. That leaves at most
4,194,151 descriptor bytes. A larger valid old descriptor would no
longer fit. Do not raise the limit or truncate a descriptor. The
[reader](../../internal/catalogprocess/root_process.go) still needs
positive EOF and original cleanup. A length field cannot establish either.

Root must retain the two original owner handles. A slot byte cannot
supply that identity. After both joins and the corresponding controller
guards, compare the vectors position by position. Reject a mismatch before
releasing either descriptor. Only the public descriptors enter
[controller framing](../../internal/catalogprocess/full_controller.go).
Never put a vector or its digest in public results or diagnostics.

## Offline replay on Core 1b38472

Run `.tools/venv/bin/python3 -B -m unittest tools.tests.test_catalog_attribute_versions`.
Tests use symbolic descriptor validation and invented owners. They cover
every truncated prefix of a short record, malformed lengths, trailing
data, swapped slots, crossed handles, zero and drift at every position,
swapped versions and the owner size boundary. Distinct public placeholders
also catch swapped or duplicated output. Fourteen temporary mutations
were detected, including a sorted comparison and private bytes in output.

For the separate temporary Go replay, compact the descriptor in the
[invented fixture](../../internal/databaseworker/testdata/catalog-invented-public.json)
and append one LF. Give both peers identical table versions from
2^64 − 18 through 2^64 − 1, reversing the second peer's row order.
In a package test construct a full owner state for each peer and call
[parseCandidate](../../internal/catalogprocess/full_profile.go). Both
private records failed the current parser. Independently strip exactly
153 bytes from each fixture record and parse the complete remainder.
Pass both accepted results to `fullControllerFrames` and feed their
concatenation to the [host reader](../../tools/catalog-collection.py).

| Data | Bytes |
| --- | ---: |
| Public descriptor per peer | 1,650,104 |
| Private record per peer | 1,650,257 |
| Runtime public envelope | 1,650,226 |
| Migrator public envelope | 1,650,227 |

The host recovered both descriptors byte for byte. This tests separate
model and reader boundaries. Production never strips a prefix. The replay
establishes neither a worst-case size nor a live installation. Before
adoption, review same-query collection, table order binding, original
process custody, private buffer lifetime, deadlines, resource use and
cleanup together. Two independent native installations and the final
[#111 operator comparison](M2-operator-protocol.md) remain open.
