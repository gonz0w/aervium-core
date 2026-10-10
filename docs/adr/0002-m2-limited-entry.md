# ADR-0002 — Limited M2 entry with open M1 acceptance

Status: Proposed, 2026-10-10. Owner: @gonz0w.
Package: [M2 first-slice review](../program/M2-durable-identity-design/README.md).

## Context and options

M1 implements all 23 scoped IAM/STS operations and has reviewed local developer
qualification. Its release, final-candidate/reference/performance acceptance and
specific personal-testing result remain separate. The maintainer has deferred
AWS work and dedicated AMD64 performance to avoid stopping independent work.
Research/design preparation is merged through PRs #67/#70.

Compare waiting for every M1 release gate, claiming M1 complete to proceed,
and approving a bounded M2 lab slice while retaining those gates. The second
option would misstate evidence; indefinite waiting conflicts with the existing
scheduling decisions.

## Proposed decision

On explicit maintainer approval, enter only M2's durable identity/bootstrap
slice under its linked PRD/EDD/TDD and ADRs. Keep M1 acceptance issues open and
all compatibility/release claims bounded to recorded evidence. Entry does not
waive an authentication, authorization, isolation, secret-handling or recovery
test; a newly found defect in these prerequisites blocks dependent implementation
until resolved. Product dependency admission remains required before use.

Permit a single-account, loopback-only C0 durable lab runtime, not M2 jobs,
agents, HA, public exposure, new AWS services or milestone completion. Preserve
M1's ephemeral runtime/reset guarantees. AWS-specific work, accounts and calls
remain deferred; AMD64 native performance remains independently deferred.

## Approval and consequences

This ADR is a proposal, not current milestone activation. Maintainer approval
of the complete design package and this explicit entry disposition is required.
Record its approving PR/revision and promote the package to the active milestone
location before implementation. CI success alone is not approval.

Parallel work can progress without inventing M1 completion. It increases the
need to distinguish developer modes, exact candidates and acceptance inventories.
Resolve a future release/compatibility claim through its own stated gates;
deferred evidence is not automatically satisfied by M2 progress.

## Revisit and supersedes

Revisit on a prerequisite security/compatibility defect, request for public/HA
deployment, broader M2 scope or final release selection. Supersedes no M1 design
or release gate; this is a proposed scheduling boundary only.
