# M2 durable UTC time and watermark — v1 candidate

Status: Admitted by maintainer merge of [Core PR #202](https://github.com/gonz0w/aervium-core/pull/202),
revision `696ce2dd2d666b1b1502e99b86f142387a6d063a`, 2026-10-12. Owner @gonz0w.
Review: [Core #201](https://github.com/gonz0w/aervium-core/issues/201), under
[schema gate #110](https://github.com/gonz0w/aervium-core/issues/110).
Requirements: M2-TIME-001, M2-STATE-002, M2-AUTH-001/003, M2-PAYLOAD-002,
M2-CRASH-001/002, M2-RESTORE-002, M2-UPGRADE-002 and M2-OPS-001/002.
Authority: approved [EDD](EDD.md), [Test Design](TDD.md),
[transaction ADR](../../adr/0003-m2-durable-identity-transactions.md), admitted
[typed payloads](secret-payload-format-v1.md), [reservation contract](reservation-contract-v1.md)
and [config/target contract](config-target-contract-v1.md).
The admitted [ADR-0005](../../adr/0005-m2-durable-time-admission.md) explicitly
refines independent watermark bookkeeping. Its merge admits the bounded design;
no clock/database/runtime implementation or qualification follows.

Maintainer merge admits this bounded representation and decision-time protocol.
It does not admit the complete schema, SQL/function/grant bodies, certificate
lifecycle, operator recovery formats, production clock API or durable runtime.
The [native/public fault matrix](time-state-test-design-v1.md) is entirely planned.

## UTC representation and comparisons

Represent each authoritative instant as this exact non-null pair:

| Field | Proposed initial-DDL representation | Inclusive bounds |
| --- | --- | --- |
| UTC Unix seconds | PostgreSQL `bigint` | 0–253402300799 |
| Nanosecond within that second | PostgreSQL `integer` | 0–999999999 |

This is 1970-01-01T00:00:00Z through 9999-12-31T23:59:59.999999999Z in
Go's Gregorian/Unix interpretation, without leap-second encodings. Zero seconds
and zero nanoseconds are a valid epoch, not an absent-row sentinel. Require both
fields, validate bounds before construction, compare lexicographically, and never
normalize negative/over-range nanoseconds, wrap overflow or repair missing state.
Null, infinity, NaN, local-time strings, timezone offsets and unknown manifest
versions are not representations of this pair.

[PostgreSQL integer types](https://www.postgresql.org/docs/18/datatype-numeric.html#DATATYPE-INT)
provide the exact scalar storage. Store no floating-point epoch, locale-dependent
text, driver-specific marshalled Go Time or one signed UnixNano number. The
[Go time contract](https://pkg.go.dev/time@go1.27.2#Time.UnixNano) limits UnixNano's
range; the pair preserves nanoseconds over the stated range without relying on it.
SQL timestamp conversion or microsecond truncation is not authoritative equality.
Physical column names, constraints and complete schema/manifest versions still
require the initial-DDL review; contract version 1 does not assign schema version 1.

Use this pair for the decision watermark, session issue/expiry and retained
creation metadata covered by the later schema. Reconstruct UTC wall instants
without a process-local monotonic component for authority comparisons. Preserve
original subsecond fields across restart/migration; public XML continues using
M1's existing time serialization. Do not round stored expiry to its display value,
copy an ingress timestamp, or change the developer store's clocks/behavior.

For a new session, use one confirmed decision instant as issuance. Add the already
validated whole-second DurationSeconds with checked seconds arithmetic, preserve
nanoseconds, require expiry greater than issuance and inside the bounds. Keep
M1's default/request/role duration limits. Never recompute an existing expiry as
restart time plus duration. A session is live only when admitted decision time is
strictly less than its original expiry; equality is expired. Deleted/recreated
role bindings, token/generation/status and policies still need their separate
locked checks. CA/leaf validation uses admitted UTC time and existing X.509
semantics; this document invents no certificate lifetimes or renewal command.

## Clock observations and scope of detection

Observe wall and monotonic time from the same local source before making a
protected decision. Retain the original monotonic-bearing observation privately
for deadlines/elapsed time, and explicitly strip monotonic information for wall
comparisons. [Go's monotonic-clock rules](https://pkg.go.dev/time@go1.27.2#hdr-Monotonic_Clocks)
mean comparing two unmodified time.Now values can conceal a wall-clock rollback.
Injected tests must control wall movement independently of elapsed/deadline time.
Never serialize monotonic ticks or carry them across reboot.

The live admission lifetime retains its greatest observed valid wall pair.
A new pair below that local floor or the authoritative committed watermark
rejects; equality is permitted. A backward movement below the local floor also
rejects when it remains above the older DB watermark. No negative tolerance,
clamping to the floor, cached timestamp, synthetic elapsed-time UTC or silent
watermark reset is allowed. A detected regression invalidates time admission for
that lifetime and suppresses readiness/results; correcting the clock does not
repair an abandoned operation. Fresh startup must reread the durable floor.

Forward movement is admitted only after the new floor is confirmed durably.
It may expire sessions/certificates immediately; there is no new lifetime or
backward correction below that floor afterward. Upper-bound overflow rejects.
This is sampled rollback detection, not authenticated/trusted real-world time,
NTP validation, detection of every between-sample adjustment, or protection from
root/DB administrator or restored storage tampering. A new process cannot recover
uncommitted observations lost in a crash; its boundary is the actual durable floor.
No claim of continuously monitored clock/readiness follows from this design.

## Independently confirmed decision floor

Propose exactly one pre-existing watermark row bound to the admitted immutable
16-byte environment ID and exact 12-ASCII-digit account ID. Complete DDL must
reject absent/duplicate/orphan/cross-context rows and prohibit runtime reset,
delete/recreate, arbitrary replacement and implicit insertion. Initialize once
under explicit fresh provisioning; a missing runtime row is not an empty clock.
The immutable catalog and initial watermark must be committed before a separate
connection uses them. Full provisioning/reset ordering remains a separate gate.

Holding live identity/config/key/target/environment/session ownership and the
one in-process transaction slot, take the account anchor FOR UPDATE before
reading authority. Independently validate and confirm the observed time floor
before evaluating time-dependent authority. The outer transaction never locks
or changes the watermark row. Its separate bounded Read Committed transaction
matches exact environment/account identity, requires observed pair >= stored pair,
and atomically advances to that pair (or confirms equality), returning exactly
one valid row with the exact matched identity and observed pair. Missing/multiple/
invalid/regressing or unexpected returned values reject without repair.
A statement result is provisional; only a positively acknowledged COMMIT makes
that pair usable for this decision. A later query cannot rescue the old decision.
The future private gate binds confirmation to the still-live operation/owner;
a detached UTC pair, caller callback or later read confers no decision permission.

This transaction changes watermark bookkeeping only. It neither relocks the
account anchor nor mutates identity/audit/catalog/active-key/counter rows or their
FK identities. Review actual triggers/FKs/function bodies and native locks for
hidden waits; an outer account lock followed by a second account lock would
self-block. Use the already required effective fsync/full_page_writes and local
synchronous commit settings. Physical SQL, trusted function ownership/search path,
PUBLIC revocation and exact writer/offline grants require separate review.

The four-connection budget remains: one dedicated session guard, one outer
transaction, one **shared sequential** bookkeeping connection for time admission
or encryption reservation, and at most one exporter/reconciliation connection.
Never hold a time transaction while starting a reservation, borrow the session
guard or open a fifth connection. External native utilities count too. Waiting
requests hold no connection; all time gates and cleanup consume the existing
operation/deadline budget, without extending it or adding a public retry.

Independence is deliberate: a confirmed floor survives authorization rejection,
identity/audit rollback, export-cap failure or later sealing failure. It is not an
identity mutation or successful public audit event. Keeping it only in the outer
transaction could discard an observed expiry when audit insertion/COMMIT fails.
ADR-0005 proposes this narrow refinement to ADR-0003's independent bookkeeping;
no unaudited identity change is permitted. Existing read/rejection/mutation audit
requirements and independent encryption-cap consumption remain unchanged.

## Startup, decisions and result delivery

Start validates the stored floor and local observations under admitted ownership,
then confirms a non-regressing current floor before admitting time-bound envelopes,
certificate use or listeners. Startup does not initialize a missing floor, change
expiry or regenerate CA/cursor/session authority. Subsequent TLS/credential-use
integration must perform the applicable admitted time checks; admission at process
start alone cannot qualify a long-running TLS or session lifetime.

For an API operation, confirm decision time after the account lock and before
locked authorization/session/quota decisions. Confirm a fresh non-regressing pair
and recheck relevant time-bound authority immediately before outer COMMIT. Retain
the same issue/expiry for a proposed allocation; do not move its start forward to
keep a slow operation alive. Any new time rejection rolls back the outer mutation
and exposes no credential; earlier confirmed floors/reservations remain consumed.
The reservation contract's pre-Seal live authorization/context revalidation also
uses a freshly confirmed time gate when time-bound authority is involved. The
counter transaction must already be closed; these bookkeeping actions remain
sequential, and a time failure burns the confirmed attempt without calling Seal.

After a confirmed outer COMMIT, gate response/one-time credential delivery on
another confirmed current pair under the retained operation slot/ownership, and
recheck delivery-relevant session/certificate expiry and live custody. The outer
transaction is now closed; use its freed capacity without exceeding the same
budget. Failure suppresses success/delivery but cannot claim the already committed
identity/audit rolled back. Explicit authorized metadata/revocation recovery deals
with an undelivered allocation; no replay or reconstruction of its one-time secret.
Read responses also require the applicable gate. These are bounded sampled decision
barriers, not guarantees that a credential stays live through network transit.
Ingress signing checks remain provisional and their existing skew rules are unchanged.

## Failures, restart and recovery

| Result | Durable floor | Outcome |
| --- | --- | --- |
| Invalid/missing context or observed regression before update | Unchanged | No authority/result; no clock repair |
| Definite abort before floor COMMIT begins | Old floor remains | No decision permission or automatic replay |
| Floor COMMIT acknowledgement lost/error/cancelled | Old or new floor may persist | No decision/result from that observation; end as unknown time-admission outcome |
| Confirmed floor, then outer failure/cancellation/crash | Advanced floor remains | No refund/reset; no identity-success claim |
| Outer COMMIT acknowledgement uncertain | Confirmed floor remains; identity/audit may commit | Existing unknown-identity recovery; no one-time secret delivery |
| Confirmed outer COMMIT, then result-time gate fails | Confirmed earlier floors and identity/audit remain | Committed but undelivered result; explicit cleanup, no false rollback |
| Normal restart/migration | Preserve exact committed pair and original expiries | Clock below floor rejects before listeners; compatible manifests only |

Unconfirmed bookkeeping cleanup cannot return a possibly executing/locked
connection to the usable pool. Confirm cleanup or retain the existing shutdown
classification/ownership, suppress readiness and stop admission. A sent cancel,
close or later count/time read is not proof. Time-admission uncertainty is a
private fixed category distinct from identity-commit uncertainty; no raw SQL,
bound values, secrets or host inventories enter public diagnostics. Dependency
recovery needs fresh admitted observations/DB state; never reuse the failed gate.

Rotation preserves the floor and original issue/expiry fields. A compatible
migration copies the pair exactly, not through lossy timestamp casts. Backup
provenance must retain it under its separately reviewed authenticated format.
Restore preserves the backup's floor and admits a current non-regressing floor
under isolated destination ownership before fresh-authority transformations/use.
It cannot lower that floor to admit a past clock, revive old sessions or keep old
trust/cursors/keys. The EDD's explicit authority reset remains mandatory. A backup
cannot reveal source decisions made after that snapshot; no stronger anti-rollback
storage guarantee or restore permission is asserted. Clock correction/recovery
command details require operator review; this proposal adds no reset command.

## Remaining acceptance

The planned [T01–T16 matrix](time-state-test-design-v1.md) requires exact-candidate
native database/driver, injected clock, crash/commit, TLS/session/public and teardown
evidence. Portable arithmetic, mocked acknowledgement, source review and merged
documents cannot satisfy M2-TIME-001 or M2-STATE-002. Process-kill receipts do not
prove power-loss durability, continuously trusted time or HA.

Full #110 schema/manifest, #112 state/audit, #106/#107 ownership, certificate and
operator/runtime/backup gates remain open. This candidate adds no runtime code,
SQL migration, public API, module/dependency, Actions workflow, VM or live service.
AWS comparison and dedicated AMD64 performance remain deferred.

The [isolated UTC metadata component](../../testing/M2-time-format-components.md)
implements bounded pair conversion, ordering and positive-second arithmetic under
Core #203. A constructed pair is detached metadata and confers no live clock or
confirmed database authority; the native/public T01–T16 gates remain open.
