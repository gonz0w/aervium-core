# Comparing fresh attribute versions before controller output

[Core #110](https://github.com/gonz0w/aervium-core/issues/110) design review.
The [fresh table proposal](M2-attribute-version-controls-2026-12-28.md)
needs both original observations from one installation. Equal public
descriptors cannot establish that the private table versions agreed.

## Where information disappears

* [C01](../../internal/catalogscope/queries/c01.sql) already reduces
  ordinary column options to a null test. Changing the predicate to
  accept a reserved option would still lose the value before comparison.
* [Full collection](../../internal/catalogscope/full.go) checks session
  identity at query zero. [captureScopeFamily](../../internal/catalogscope/scope.go)
  retains only indices one through five. The resulting scope has no
  current-session field. Both peers can produce identical descriptors.
* The [owner](../../internal/catalogprocess/full_entry.go) writes only
  the public descriptor after collection and cleanup. The [root reader](../../internal/catalogprocess/root_process.go)
  joins that process and [parses](../../internal/catalogprocess/full_profile.go)
  one complete descriptor of at most four MiB. Its digest covers those bytes.
* The [controller](../../internal/catalogprocess/controller.go) keeps
  bytes and digest in each ordered slot. [Framing](../../internal/catalogprocess/full_controller.go)
  assigns the peer by slot. The [host](../../tools/catalog-collection.py)
  can verify envelope order and hashes. It cannot recover discarded observations.

## Proposed review boundary

Keep each private table map with its candidate from the same C01 rows.
Validate all 156 keys and array bounds in the original collection.
A revised owner output contract would have to carry both parts together
on the original pipe. Reject mixed profiles, trailing data and incomplete
pairs. Review framing, decoding, visibility, memory limits and disclosure
before changing the [owner contract](../milestones/M2-bootstrap-control-plane/catalog-full-peer-entry-source-v1.md).
The current parser has no private field. Adding a second line to today's
descriptor would violate that contract.

Root already owns the installation, peer order, attempt and process
handles. Keep these associations in root through original joins. Never
select a slot from a claimed peer name alone. The earliest comparison
point is after the second owner joins and passes the controller guard,
before accepting the second result. Require complete equal maps keyed
by table and fail the entire pair on disagreement. Discard private values
before framing. Keep the original observer dialogue, four connection
openings, absolute deadlines, terminal joins and [release conditions](../milestones/M2-bootstrap-control-plane/catalog-full-controller-source-v1.md).
Never retry a query to fill a gap. No log position belongs in public
descriptors, diagnostics or receipts. Validate each installation independently.

## Portable checks and limits

Run `.tools/venv/bin/python3 -B -m unittest tools.tests.test_catalog_attribute_versions`.
The joined-owner cases use opaque local objects for the two retained
owners and invented descriptor bytes. They exercise wrong sessions,
missing or reused slots, reordered or foreign owners and a bad second
observation despite equal public bytes. The model assumes custody and
successful joins. It cannot prove either or validate a wire format.

A temporary race-enabled Go overlay on
`4afe58b758972575b281d006053267f3413dba35` used a new
[fullSourceFixture(true)](../../internal/catalogscope/full_test.go)
and five-second context per call to `ObserveInstalled`. Set only
`rows[0].data[0][0]` to the supplied session name. For both
`aervium_runtime` and `aervium_migrator`, matching names produced
36 queries and identical 1,650,104-byte descriptors with SHA-256
`f7258390067cdbf7114e657aaa189c4824f720002ec1b7a73ebb00bb348ad3f3`.
Each crossed name failed on the first query with no bytes. These were
invented rows on a borrowed session. Repeating all four cases with
`fullSourceFixture(false)` and the owner's `CollectFull` gave identical
results and closed each original fake session exactly once. Neither the
installed profile nor the operator comparison is qualified by these tests.

## Installed checks have different ownership

The [installer](../../internal/databaseworker/install_backend.go) verifies
its uncommitted schema on its own connection. A second peer cannot inspect
that transaction's new tables. Preserve in-transaction validation and the
pre-commit refusal path. Keep two-peer qualification on a committed
installation distinct from this check.

The [installed C13 path](../../internal/databaseworker/catalog_backend.go)
compares the original locked view and a fresh view on the sequential
bookkeeping connection. Both observations use the guard role. They are
not a runtime/migrator pair. If version values are projected away, the
two stable comparisons alone cannot detect a changed table version with
unchanged object identities. Review retaining the initial private map
alongside the original objects for that span only. Require equality on
each fresh check, positive fresh rollback and the existing original
[lease and cleanup rules](../milestones/M2-bootstrap-control-plane/catalog-installed-composition-source-v1.md).
Do not carry a map across installations or treat it as permission to start.

A second temporary Go overlay on `e7d0699577e096c7ad070dc1bacbf116fac357db`
used [catalogInterceptOwner](../../internal/databaseworker/catalog_source_test.go)
under `testing/synctest`. Change only `no_options` (zero-based query 11,
field 19) from true to false for the first or last of the 156 rows.
For fresh-only faults, first complete a clean begin and create a separate
intercept with a newly decoded fixture. Ordinary and race builds agreed.

| Fault location | Cases | Observed refusal |
| --- | ---: | --- |
| Original begin | 2 | Stopped after C01 with original transaction held until finish |
| Fresh pre-use | 2 | Stopped after C01, rolled fresh transaction back to idle and refused replay without another query |

In all four cases the caller remained live, the guard failed, and the
original transaction returned to idle on finish without clearing failure.
These tests exercise today's boolean. They cannot detect a change between
two individually valid version numbers. The future comparison needs that
negative case before [operator validation](M2-operator-protocol.md).

## Testing repeated installed observations

The [portable span cases](../../tools/tests/test_catalog_attribute_versions.py)
exercise the proposed comparison separately from two-owner qualification.
Run `.tools/venv/bin/python3 -B -m unittest tools.tests.test_catalog_attribute_versions`.
The [database guard](../../internal/databaseworker/database_backend.go)
selects `postgres` for the administrator and `aervium_runtime` otherwise.
Keep the original connection distinct from the sequential bookkeeping
connection. Require the same guard role and independently expected
descriptor at every observation.

For each of the 18 ordinary tables, change all of its column versions
together, leaving the symbolic bytes and the other 17 tables unchanged.
Reject that observation both on first use and after a successful fresh
check. A later good observation cannot repair the failure. The tests
also require complete inventories and positive rollback evidence before
accepting each fresh check. They reject an empty trace for a requested
protected use. Ten temporary mutations failed, including early success
after the first check and accepting a truthy integer as cleanup evidence.

These are invented traces. The caller supplies the expected descriptor,
connection identities and rollback outcomes. This model assumes the
existing object, lock, transaction and deadline checks. It does not
implement a database call or establish live custody. No private version
map survives a trace.
