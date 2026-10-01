# Engineering Standards

## Go baseline

Once Go code begins:

- one current supported Go release is pinned per repository;
- `gofmt` is non-negotiable;
- `go vet ./...` required;
- `go test ./...` required;
- `go test -race` where the target platform/toolchain supports it and the test is meaningful;
- `staticcheck` used as a focused correctness linter;
- `govulncheck ./...` required;
- `gosec` or equivalent focused security analysis evaluated/pinned in M0/M1;
- fuzz targets for parsers/security boundaries;
- no unused generic framework packages “for later.”

Avoid a giant linter aggregator simply to maximize badge count. A small explicit set of tools is easier to understand and upgrade.

## Dependency rules

A runtime dependency requires:

- owner/reason;
- license approval;
- security/release-health check;
- clear job;
- replacement/removal path;
- ADR if architecturally significant.

Do not add a dependency because it saves ten lines once.

## Error handling

- internal errors preserve causal context;
- public AWS-compatible errors are mapped deliberately;
- never leak secrets/internal topology in user-facing messages;
- request/job IDs connect API errors to audit/operator logs.

## Configuration

- explicit typed configuration;
- sane defaults only where behavior is unambiguous;
- secrets never live in ordinary config files;
- startup validates configuration and fails clearly;
- configuration schema/version changes are documented.

## Observability

Every long-running process defines:

- health/readiness behavior;
- structured logs;
- request/job correlation IDs;
- basic metrics;
- audit events where privileged actions occur.

## Database/state changes

- migrations are forward-reviewed and rollback-aware;
- migrations are idempotent where possible;
- application rollout order is documented for mixed-version windows;
- destructive schema changes require explicit migration plan.

## Generated code

Generated code must be reproducible from pinned inputs. The repository records generator version/input hash and CI verifies generated output is current.
