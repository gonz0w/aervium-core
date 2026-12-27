# Runtime evidence required before full catalog collection

[Core #110](https://github.com/gonz0w/aervium-core/issues/110) still needs an
independently reviewed runtime for full collection. The [p8 measurement](M2-fd-p8-observation-2026-12-27.md)
passed six descriptor tests using PostgreSQL 18.7 packages without starting
PostgreSQL. The full collection code selects the [18.6 receipt](../milestones/M2-bootstrap-control-plane/dependency-native-receipt-2026-10-10.json).
That release previously [failed its package audit](M2-postgresql-18.7-refresh-2026-11-29.md).
Keep collection disabled. A fresh full runtime review must precede any switch.

## Offline comparison

Compared the two FreeBSD runtime receipts at main `62fcab0`. Match executable
rows by name and library rows by requested path. Resolve canonical paths
through the [original preparation record](M2-catalog-builder-preparation-2026-10-13.json)
for the old set and the [descriptor receipt](../milestones/M2-bootstrap-control-plane/dependency-fd-runtime-receipt-2026-11-29.json)
for the new set. All 19 requested-to-canonical library mappings agree.

| Check | Difference |
| --- | --- |
| Six executables | All six sizes and hashes changed, including the server and initialization tool |
| Nineteen libraries | Size and hash changed for libcrypto, libssl and libpq |
| [Controller source pins](../../internal/catalogprocess/full_postgres_pins.go) | All 20 match the old inventory. The server and those three libraries would fail with the descriptor runtime. |

The [portable test](../../tools/tests/test_catalog_collection.py) intercepts
guest commands. It checks the historical set as a positive control, then
substitutes each of the nine new hashes and sizes independently and the
entire descriptor set. Each substitution must stop collection.

For each of the four [catalog binaries](M2-full-catalog-entries-source.md),
both retained builds matched the recorded sizes and hashes. Reading the
ELF headers without executing them confirmed FreeBSD amd64 executables with
loadable segments and no PT_INTERP or PT_DYNAMIC segment. This says nothing
about the libraries used by SSH, the shell, env or the database server.

## Source review for a replacement

Use the archive digests in the historical receipt and the
[18.7 source lock](../milestones/M2-bootstrap-control-plane/dependency-postgresql-18.7-source-lock.json).
Compare regular members after stripping the top-level release directory.
Across the two verified upstream archives, the 64 declarations from a
line beginning with `CATALOG(` through its closing `FormData_` typedef in
`src/include/catalog/*.h` match byte for byte. The control file header,
catalog version header and pidfile header also match. This is a source
comparison only. It excludes Ports patches, generated values and live data.

Two differences require specific review.

- PostgreSQL 18.7 documents reserved attribute version data in
  `src/backend/catalog/README.attver.md`. The key `pg_attver` uses
  `pg_attribute.attoptions`. The c01, g03 and g05 queries require null
  options. Check the exact fresh schema, indexes and TOAST relations on
  both installations. Keep unexpected options fatal. Matching declaration
  text cannot establish the stored values.
- `src/backend/postmaster/postmaster.c` changed. Reconcile actual executable,
  loader, parent, startup time, PID file and socket observations against
  the original live child before accepting ownership.

The role and scope queries, database worker and schema installer check
`server_version_num` against `180006`. The standalone observer checks
the text version too. A reviewed transition must cover these predicates,
catalog profile names, fixed controller pins, receipts, both worker and
entry rebuilds and any affected signed descriptor inputs together. Preserve
the old records and reject mixed versions.

Collection checks the host dependency receipt against the reviewed profile
before opening build artifacts or invoking Git. The signed source inventory
uses the same bytes checked for each receipt. After setup the host reads and
verifies the dependency receipt again before querying guest file identities.

## Entry and installation sequence

1. Establish an independent source-derived expectation for the restricted
   SSH command chain, loader and root controller environment. The controller
   captures descriptors after configuring standard streams and deadlines
   and before reading admission. The successful root test binary cannot
   supply that table. Review a separate bounded measurement packet first.
2. Require reviewed evidence at both the [host](../../tools/catalog-collection.py)
   and [controller](../../internal/catalogprocess/full_controller_entry.go)
   gates. Leave both absent until the expected and observed profiles match.
3. Follow the [fixture custody plan](../milestones/M2-bootstrap-control-plane/catalog-installed-fixture-custody-v1.md)
   for two fresh installations with different role OIDs, both complete peer
   catalogs, resource accounting and confirmed teardown. Compare the final
   accepted installation manifest with the operator contract for #111.

This comparison authorizes no guest, service, profile or baseline change.
