# ADR-0001 — M1 developer identity slice and runtime boundary

Status: Accepted by [design PR #4](https://github.com/gonz0w/bsdcloud-core/pull/4). Date: 2026-10-01. Owner: @gonz0w.

## Context

The roadmap places shared compatibility/identity before the durable M2 control
plane. M1 needs real signed clients, keys, authorization and sessions, while the
foundation favors base facilities and the Go standard library. A production
credential store introduces persistence, encryption, migration, backup and
multi-node consistency obligations beyond a protocol/identity first build.

## Decision drivers and options

Compare a restricted process-local developer slice, an on-disk JSON credential
store, and bringing PostgreSQL/secret management forward from M2. Compare
hand-written typed Query adapters for a declared subset with generating broad
service handlers from every upstream model operation. Terraform's IAM provider
needs extra reads/cleanup calls beyond the candidate CLI/SDK workflows.

## Decision

Adopt the [M1 PRD](../milestones/M1-compatibility-identity/PRD.md),
[EDD](../milestones/M1-compatibility-identity/EDD.md) and
[TDD](../milestones/M1-compatibility-identity/TDD.md) for a single-account,
loopback-only, ephemeral developer release with 23 explicit operations. Use
Go 1.27.1 standard library at runtime and hand-written bounded Query/XML adapters
verified against pinned models and independent official clients. Keep the SDK
and CLI in conformance tooling; no runtime dependency is adopted from them.

Target C1/C2 only after test evidence; defer Terraform C3 and production C4.
Do not add a persistent secret file or imply that a memory-store interface
approves a future database. Durable encrypted credential state and deployment
require M2's design. Accept no public exposure until the edge/abuse design exists.

## Consequences

The first build can prove signing, policy/trust and session boundaries without
daemon dependencies or secret-at-rest assumptions. Restart destroys all identity
state; users must recreate developer fixtures. This release is unsuitable for
production identities. Client behavior remains independently tested, and the
field contract can expand through normal design/implementation review.

Manual adapters require disciplined model/field regression checks. Terraform
support is delayed, and replacing the memory backend will need a state/migration
and key-management design rather than a drop-in promise.

## Validation and revisit

[Research findings](../research/M1-compatibility-identity/client-findings.md)
and the TDD document evidence and gaps. No product tests have run yet. Revisit
when the maintainer requests Terraform in M1, durable developer identities become
necessary, model drift makes adapter maintenance excessive, or M2 begins. A
scope change updates the PRD/EDD/TDD before new implementation work.

## Supersedes

None. Accepted by the maintainer merge of design PR #4.
