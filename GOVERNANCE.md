# Governance

## Initial model

The project begins with maintainer-led governance and transparent technical decisions in Git.

## Maintainers

Maintainers may merge changes, approve releases, and accept ADRs within owned areas. Security-sensitive ownership is represented in CODEOWNERS.

## Decision process

- routine implementation: pull request review;
- durable architecture: ADR + review;
- service scope: PRD approval;
- engineering design: EDD approval;
- release proof: TDD gates;
- emergency change: documented break-glass path followed by retrospective/test coverage.

## Ownership

Ownership must be explicit for security-sensitive and stateful areas. CODEOWNERS is updated as the team grows.

## Changes to governance

Governance changes require a reviewed pull request and should not be bundled with unrelated code.
