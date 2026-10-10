# ADR-0003 — Serialized PostgreSQL identity and audit admission

Status: Accepted, 2026-10-10. Owner: @gonz0w.
Related: [EDD](../milestones/M2-bootstrap-control-plane/EDD.md),
[TDD](../milestones/M2-bootstrap-control-plane/TDD.md),
[research](../program/M2-durable-identity-research.md).

Approved by maintainer merge of [Core PR #72](https://github.com/gonz0w/aervium-core/pull/72), 2026-10-10, revision `403b93d408699615ad6d2064ff3969324b7b2a6f`.

## Context and options

The memory store's mutex and undo callback cannot guarantee recovery across
process/database failure. Compare a custom snapshot/journal, an embedded store,
and baseline PostgreSQL with a focused Go driver. A custom journal needs its
own crash/migration/transaction proof; an embedded store changes the baseline
and its native dependency review. PostgreSQL has explicit transaction/recovery
facilities and native BSD support evidence, but adds installation, privileges,
configuration, resource and upgrade obligations.

## Decision

Use PostgreSQL for the bounded single-account lab, with direct pgx rather than
an ORM. PostgreSQL 18.6/pgx v5.11.0 are source-verified candidate pins; complete
the full module/native package license/advisory/provenance admission before
their product use. Track dependency locks and package installation in the
[admission record](../milestones/M2-bootstrap-control-plane/dependency-admission-2026-10-10.md).

Serialize one in-process state transaction and acquire the persisted account
anchor row before reloading credentials, policies/trust, quotas and resources.
All authorized decisions, including reads, revalidate under that boundary.
All stateful writers follow the same lock protocol; the first slice does not
claim scalable multi-writer operation. A maximum four-connection pool leaves
bounded capacity for encryption-attempt reservations and audit export.

Commit identity mutation and its redacted attempt/result audit records together.
Export admitted records at least once with stable event IDs and strict backlog
caps. This changes durable-runtime audit admission explicitly; keep the M1
developer file-sink behavior unchanged. No file/database two-phase transaction
or tamper-proof administrator claim is made.

Preserve safe flush settings. Unknown commit acknowledgement remains unknown;
no automatic replay of CreateAccessKey/AssumeRole or invented public idempotency
parameter. An operator resolves orphan allocations by reads/revocation, not
re-delivery of one-time secrets. Encryption-attempt counters are independent
durable bookkeeping and may advance on rejected mutations; identity state may not.

## Consequences and validation

The single-account serialized path is simple to reason about but limits
throughput. Driver/daemon dependencies and two durable audit copies require
admission and operational evidence. Verify lock ordering, revocation races,
capacity limits, read/rejection auditing, flush settings, commit ambiguity and
export failure against a real native database, not mocks alone.

## Revisit and supersedes

Revisit for multi-account/multi-writer scaling, a concrete job/event delivery
requirement or changed transaction/audit semantics. It does not adopt NATS or
supersede M1's process-local ADR; the new runtime is a separate reviewed choice.
