# ADR-0005 — Independently confirmed durable decision time

Status: Accepted by maintainer merge of [Core PR #202](https://github.com/gonz0w/aervium-core/pull/202),
revision `696ce2dd2d666b1b1502e99b86f142387a6d063a`, 2026-10-12. Owner: @gonz0w.
The original proposal and its limitations remain below; acceptance is design-only.
Review: [Core #201](https://github.com/gonz0w/aervium-core/issues/201), under
[schema gate #110](https://github.com/gonz0w/aervium-core/issues/110).
Related: approved [EDD](../milestones/M2-bootstrap-control-plane/EDD.md),
[ADR-0003](0003-m2-durable-identity-transactions.md), proposed
[time-state contract](../milestones/M2-bootstrap-control-plane/time-state-contract-v1.md)
and [Test Design](../milestones/M2-bootstrap-control-plane/time-state-test-design-v1.md).

## Context and alternatives

M2 requires a nondecreasing durable UTC watermark and original session expiry
across normal restart, with observed clock regression rejected. Updating only a
process-local maximum loses it on restart. Updating only inside the outer identity/
audit transaction can lose a time-dependent expiry decision when that transaction
rolls back, including audit-cap/insert failure. A cached timestamp or clamping a
regressing clock to the previous floor conceals rollback rather than rejecting it.
Trusted remote time, hardware anti-rollback storage and continuous monitoring add
architecture outside the admitted single-account local first slice.

## Proposed decision

Store exact bounded UTC seconds/nanoseconds and propose a separate confirmed
watermark transaction as independent bookkeeping before time-dependent authority.
The outer account lock remains held, but the second transaction touches only a
pre-existing exact-context time row and never relocks/mutates account/catalog/
identity/audit/counter rows. Share the reservation connection sequentially; retain
the four-connection bound and dedicated session guard. A returned row or uncertain
COMMIT is not authority. Retain original issue/expiry, explicit wall comparisons,
local regression invalidation and the contract's pre-commit/result time gates.

A confirmed floor may survive a rejected or rolled-back identity decision. This
refines ADR-0003's independent-bookkeeping boundary to include time floors as well
as encryption reservations. Identity/audit atomicity, admitted rejection auditing,
secret disclosure and unknown-identity recovery remain unchanged. This proposed
ADR neither silently changes ADR-0003 nor admits arbitrary independent state writes.
Maintainer merge is required to adopt this bounded refinement.

## Consequences, validation and revisit

Additional sequential commits consume the existing operation budget and must be
measured later; no throughput/latency acceptance follows from source review. A
forward clock mistake can make the durable floor unusable until corrected time
catches up; no reset/recovery command is invented. Detection is sampled and
bounded by durable observations, not authenticated UTC or protection from a
privileged administrator, uncommitted crash observations or later-than-backup state.

Physical SQL/privileges, hidden locks, effective flushes, lost acknowledgement,
late expiry/delivery, native clock injection, TLS/public/runtime integration and
cleanup require their own reviewed implementation/receipts. This design installs
nothing and closes no full M2 gate. Revisit for a reviewed trust/time source,
operator clock-recovery proposal, multi-writer architecture or measured budget
failure; AWS comparison and dedicated AMD64 performance remain deferred.
