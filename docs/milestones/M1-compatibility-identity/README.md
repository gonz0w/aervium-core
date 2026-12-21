# M1 — Compatibility spine and identity

Status: Approved, 2026-10-01; adopted by [design PR #4](https://github.com/gonz0w/aervium-core/pull/4). Owner: @gonz0w.

The maintainer [accepted M1 for development](https://github.com/gonz0w/aervium-core/issues/1)
on December 15, 2026. [Beta and release review](https://github.com/gonz0w/aervium-core/issues/120)
retain the remaining testing and compatibility decisions.

The approved design defines a first executable developer slice with
23 IAM/STS operations, shared signing and authorization, and CLI/SDK workflows.
It is a restricted, single-account, process-local environment. Durable identity
storage and production deployment are M2 follow-ups; Terraform IAM resource
acceptance remains a separate scope choice.

- [PRD: scope and outcomes](PRD.md)
- [Operation and field contract](operation-scope.md)
- [EDD: implementation design](EDD.md)
- [TDD: test design and release evidence](TDD.md)
- [Accepted architecture decision](../../adr/0001-m1-developer-identity-slice.md)
- [Research evidence](../../research/M1-compatibility-identity/manifest.md)

## Review decisions

The maintainer merged [design PR #4](https://github.com/gonz0w/aervium-core/pull/4)
at commit `e67c1b432afeb65acb2c8b2d7df6581375f66591`, approving the operation/field
subset, restricted policy grammar, process-local credential state, and C2
developer target with Terraform C3 deferred. The design is approved and ADR
0001 is accepted. The [first-slice runbook](../../testing/developer-identity-probe.md)
and [current implementation matrix](../../compatibility/M1-identity-probe.md)
record the smaller executable scope and remaining evidence gates.

The open evidence items in the TDD are validation work after implementation,
not claims of existing compatibility. No C1/C2 claim is allowed until its exact
release gates pass. A request for Terraform in M1 requires revising the scope
and test matrix before implementation, rather than silently expanding it.

## Implementation sequence after approval

1. Standard-library Go module, raw request handling, XML envelopes, signature
   verification and the authenticated `GetCallerIdentity` probe (C0 first).
2. Account-scoped memory state, users, access keys and inline authorization.
3. Roles, trust evaluation, session credentials and expiration.
4. Black-box official SDK/CLI workflows in the Conformance repository, native
   BSD gates, reference observations and a measured compatibility report.

Each step uses a signed implementation PR, stable test IDs from the TDD, and
maintainer merge. The Console has no M1 implementation work.
