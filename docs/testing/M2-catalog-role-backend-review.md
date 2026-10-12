# M2 disposable role-backend source and bound review

Date: 2026-10-12. Scope: proposed design under
[Core #225](https://github.com/gonz0w/aervium-core/issues/225), schema gate #110.
Authority: [backend contract](../milestones/M2-bootstrap-control-plane/catalog-role-backend-v1.md)
and [planned BK01–BK10](../milestones/M2-bootstrap-control-plane/catalog-role-backend-test-design-v1.md).
The [machine-readable review](M2-catalog-role-backend-review-2026-10-12.json)
binds the inspected upstream files, unchanged local sources and derived limits.
This is design evidence; no protocol/worker/SQL/native case has run.

## Source and calculations

Re-downloaded pgx v5.11.0 from the official Go proxy and verified its ZIP SHA-256
against the accepted source receipt:
`ada62e95244336484f86c274e04a6845f0c494c93b69d24f2ac4181b7c58b11d`.
Inspected exact configuration/defaults, protocol readers/decoders, context watcher,
Rows, connection/transaction cleanup and internal background/allocation sources.
Archive/source review identifies ambient parser probes, body versus field-count
allocation limits, prefetched buffering and asynchronous cleanup/cancel behavior.
The contract responds with explicit subprocess environment, early byte/shape
guards and process/server-exit confirmation. Those responses still need execution.

An independent Python calculation reconciles column names to admitted R00–R03
bytes and the merged mapper, and B00 names to the proposed template. PostgreSQL
protocol body formulas independently yield RowDescription/DataRow maxima:
B00 285/47, R00 152/42, R01 337/85, R02 41/7, R03 38/7 bytes.
These exclude the five-byte frame header. Four exact admitted query bytes and
twelve protected files compare unchanged to merged base
`781de842c03ff23453c5671c7ddf9e56a9463389`.
Transport/frame/pipe ceilings are proposed policy, not observed native maxima;
the existing semantic artifact's 1,005-byte cap retains its earlier evidence.

One draft preservation check named a nonexistent byte-codec filename and failed
before producing a receipt. It was corrected to the tracked `bytes.go`; the final
comparison passes. It is not a product change, native failure or waived criterion.
Earlier dependency, SQL fixture and component receipts retain their own failed
and skipped attempts. The new receipt does not rewrite their qualification.

## Verification and remaining acceptance

Run the documentation foundation lane: `make check lint test secrets`, with
independently verified pinned checker binaries and archive metadata. It includes
Markdown links, shell/Actions lint, the existing tooling regressions and redacted
secret scanning. Local checks pass, including all 68 tooling regressions and no
detected secrets. The PR records exact signed candidate CI separately.
No Go implementation changed, so full Go/fuzz/native suites are not requested by
this documentation slice. The existing conservative CI selector remains unchanged.

BK01–BK10 and full native RS01–RS09 remain planned. The product module, all internal
code, fixture SQL/controller, source inventory, previous native/component receipts
and quality/workflow scripts remain unchanged. Native baseline stays null.
Builder Python/expat findings and #76 require separate upkeep before VM reuse;
old dependency scan results are not a current actual-worker advisory scan.

After maintainer admission, implement only the disposable backend and synthetic
fault lanes, then separately qualify exact native candidates and resource/cleanup
bounds. Complete catalog, custody/identity/races, product startup/persistence,
operator/restore/public/release gates stay open. AWS comparison and dedicated
native AMD64 performance stay deferred. No service, VM, workflow or runtime
dependency was added or executed by this review.
