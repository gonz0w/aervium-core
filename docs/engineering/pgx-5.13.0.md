# Core driver update to pgx v5.13.0

The [Core module](../../go.mod) uses pgx directly for the M2 PostgreSQL
worker. This update carries [#401](https://github.com/gonz0w/aervium-core/pull/401)
and retains the [transaction design](../adr/0003-m2-durable-identity-transactions.md).
It changes no schema, stored bytes, service configuration or startup gate.

## Inputs and compatibility

| Module | Previous | Selected | Use |
| --- | --- | --- | --- |
| [pgx/v5](https://github.com/jackc/pgx/compare/v5.11.0...v5.13.0) | v5.11.0 | v5.13.0 | Direct driver for the worker and state controller |
| [puddle/v2](https://github.com/jackc/puddle/compare/v2.2.2...v2.2.3) | v2.2.2 | v2.2.3 | Required by the upstream module graph. Neither package imports the pool. |

Jack Christensen and contributors maintain both MIT-licensed modules.
The [upstream manifest](https://github.com/jackc/pgx/blob/1e38d71d74e94fd3b35cbe5b3415109a870d5b91/go.mod)
requires Go 1.25.0. Core retains Go 1.27.5, pgpassfile v1.0.0, the
existing pgservicefile revision and x/text v0.41.0. The [checksums](../../go.sum)
cover the selected archives and manifests.

The [upstream changes](https://github.com/jackc/pgx/blob/v5.13.0/CHANGELOG.md)
include client certificate reloads, stricter row handling and a correction to
retry classification after losing a connection during a response.
The [database worker](../../internal/databaseworker/database_backend.go)
uses a fixed Unix socket, excludes certificate options and rejects TLS and
fallback configurations. The [state controller](../../internal/statecontrol/pgx.go)
checks field descriptions and raw row widths. A lost commit response still
requires reconciliation. This update adds no retry path.

## Verification and recovery

Check the root graph with the pinned Go wrapper and run the combined checks.
The independent [observer](../../tools/qualification/catalog-role-observer/go.mod)
and [worker](../../tools/qualification/catalog-role-worker/go.mod) keep their
own locks. The [earlier native admission](../milestones/M2-bootstrap-control-plane/dependency-native-admission-2026-10-10.md)
describes v5.11.0. Verify the exact driver, server packages, connection
lifecycle and failure cases again on the native target before relying on this
version for durable activation. [Catalog qualification](https://github.com/gonz0w/aervium-core/issues/110)
remains separate.

If compatibility regresses, revert both root module files together through
review. Rebuild and repeat verification before use. Keep prior receipts tied
to the revisions that produced them.
