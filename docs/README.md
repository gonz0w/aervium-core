# Aervium documentation

Start with the [developer preview](../README.md) to see what runs today.
Core serves identity requests, the [Console](../console/README.md) makes
them, and [Conformance](../conformance/README.md) checks what a client
actually receives.

## Tutorials

- [Follow a caller identity request](getting-started.md#follow-a-caller-identity-request) from the API contract to a recorded SDK result. No build or network access is needed after checkout.
- [Run the local identity demo](getting-started.md#run-the-local-identity-demo) to exercise users, keys, roles and sessions against a temporary server.
- [Check the durable installer offline](getting-started.md#check-the-durable-installer-offline) to compare the SQL plan with the reviewed schema.
- [Check bootstrap inputs](getting-started.md#check-bootstrap-inputs) to try the durable configuration and account rules with synthetic data.

## How-to guides

| I want to… | Follow this guide |
| --- | --- |
| Prepare a checkout or fix a failed source check | [Development setup](engineering/development.md) |
| Start Core manually and inspect listener health | [Developer server and diagnostics](testing/developer-identity-probe.md) |
| Find the Console configuration and sign-in requirements | [Console configuration](../console/README.md#configuration) |
| Compare restore and rotation with synthetic data | [Offline recovery checks](milestones/M2-bootstrap-control-plane/backup-manifest-v1.md#rehearse-recovery-decisions-offline) |
| Find gaps in audit exports or compare recovered records | [Check an audit interval](testing/M2-audit-export-source.md#check-an-audit-interval) |
| Check reset, isolation or recovery after a lost response | [Conformance operator tests](../conformance/README.md#operator-tests) |
| Propose a change or document new behavior | [Contribution guide](../CONTRIBUTING.md) and [document lifecycle](process/document-lifecycle.md) |
| Report a suspected security problem privately | [Security policy](../SECURITY.md) |

## Reference

| Subject | Authoritative details |
| --- | --- |
| IAM and STS | [Request fields and results](milestones/M1-compatibility-identity/operation-scope.md) · [Implementation matrix](compatibility/M1-identity-probe.md) |
| Console | [Supported reads and UI limits](../console/docs/compatibility/c0-identity.md) · [List and detail navigation](../console/docs/milestones/C0/IAM-ROW-LOOKUP.md) |
| Conformance | [Operation map](../conformance/docs/testing/M1-operation-traceability.md#all-23-operations) · [Compatibility levels](../conformance/docs/compatibility-levels.md) |
| Durable identity in development | [Configuration](milestones/M2-bootstrap-control-plane/config-target-contract-v1.md) · [Operator contract](milestones/M2-bootstrap-control-plane/operator-contract-v1.md) · [Audit export](milestones/M2-bootstrap-control-plane/audit-export-schema-v1.md) |
| Verification | [Local checks](engineering/local-ci.md) · [Execution boundaries](policy/execution.md) · [Evidence by component](testing/README.md) |

## Explanations

- [How an identity request works](architecture/README.md) explains the API boundary, state lifetime and independent client checks.
- [Why three Go modules share one repository](program/REPOSITORY_STRATEGY.md) explains what changed during consolidation.
- [Why durable identity comes next](milestones/M2-bootstrap-control-plane/EDD.md) covers the single-writer design and recovery constraints.
- [Architecture decisions](adr/README.md) and the [longer-term platform plan](program/PROJECT_PLAN.md) separate accepted decisions from planned services.

## Project status

[Milestones](milestones/README.md) link design packages to their acceptance
records. Use [GitHub Issues](https://github.com/gonz0w/aervium-core/issues)
and the [shared project](https://github.com/users/gonz0w/projects/4) for
current work, ownership and dependencies. Repository and project access
may be required.
