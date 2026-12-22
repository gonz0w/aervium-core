# Aervium Conformance

Conformance tests what an external client can observe. The Go probes send
requests through the public APIs and check the responses against independent
expectations. They do not import Core internals or query its database.

**Start with the [local identity demo](../docs/getting-started.md#run-the-local-identity-demo).**
It builds the developer server and SDK probe from this checkout, runs a
disposable account on loopback and checks shutdown. No AWS account is needed.

## What the results mean

The [operation map](docs/testing/M1-operation-traceability.md#all-23-operations)
covers the 21 IAM and two STS operations in the [developer contract](../docs/milestones/M1-compatibility-identity/operation-scope.md).
Each report describes the binaries and cases it actually exercised.
[Compatibility levels](docs/compatibility-levels.md) distinguish protocol,
operation, workflow, tool and production claims. Live AWS comparison and
dedicated performance qualification remain deferred.

| Question | Check |
| --- | --- |
| Did the SDK decode the expected fields? | [Fields and relationships](docs/testing/sdk-field-contract.md) · [Temporary session results](docs/testing/session-result-contract.md) |
| Did the wire response match the contract? | [Success XML](docs/testing/query-success-contract.md) · [Error XML](docs/testing/query-error-contract.md) · [GET and POST](docs/testing/raw-query-transport-contract.md) |
| Does pagination survive a change between pages? | [Users](docs/testing/user-pagination-contract.md) · [Roles](docs/testing/role-pagination-contract.md) |
| What happens after a rejected write? | [State preservation](docs/testing/rejected-mutation-state.md) |
| Which client workflows were exercised? | [CLI and SDK workflows](docs/testing/client-workflows.md) |

## Operator tests

These tests control disposable processes or inspect private diagnostics.
Keep their results separate from public API assertions.

- [Process reset](docs/testing/process-reset.md) and [independent fixtures](docs/testing/fixture-isolation.md) check what survives a restart and what stays isolated.
- [Lost responses](docs/testing/response-recovery.md) cover an operation whose result the client never received.
- [Startup refusal](docs/testing/startup-rejection.md) covers invalid inputs and fixture permissions.
- [Upgrade and rollback](docs/testing/upgrade-rollback.md) compare developer builds. They do not exercise a durable database migration.
- [Health and audit diagnostics](../docs/testing/developer-identity-probe.md#operator-health-and-diagnostic-acceptance) explain the extra checks selected by `--diagnostics`.

## Development and evidence

Use [one checkout](../docs/engineering/development.md). From its root,
`make -C conformance check lint secrets` checks this component using prepared
tools. Run `make monorepo-source` for all components.

The client uses the [AWS SDK for Go v2 and Smithy versions in go.mod](go.mod)
for signing and identity requests. CI regenerates the [six synthetic signing
vectors](testdata/sdk-vectors.json) and compares them with the reviewed
fixtures. See the [dependency review](docs/engineering/go-dependencies.md)
for SDK and analyzer changes.

The SDK label comes from the Go modules linked into the probe. For older
reports, [compare the label with the retained binary](../docs/compatibility/M1-identity-probe.md)
before using a version as evidence. Keep the original report unchanged.

[Evidence guide](../docs/testing/README.md) · [Project policy](PROJECT.md) · [Contributing](CONTRIBUTING.md) · [Roadmap](docs/milestones/github-roadmap-index.md) · [License](LICENSE)

[Back to Aervium](../README.md) · [Documentation](../docs/README.md)
