# Durable registration and restart control transactions

This source continuation implements the fixed SQL portion of the adopted
[transaction](../../adr/0003-m2-durable-identity-transactions.md),
[bookkeeping](bookkeeping-schema-v1.md), [operator](operator-contract-v1.md),
[time](time-state-contract-v1.md) and [reservation](reservation-contract-v1.md)
contracts. It changes no persistent schema, role, grant, key format or trust
choice. Refs [Core #112](https://github.com/gonz0w/aervium-core/issues/112),
[#111](https://github.com/gonz0w/aervium-core/issues/111) and
[#114](https://github.com/gonz0w/aervium-core/issues/114).

## Concrete source boundary

`internal/statecontrol` is intended to run inside the fixed same-identity
database worker. It accepts an already owned original PostgreSQL connection,
not a DSN, connector, SQL directory, role selector or authority callback. It
does not dial, launch a child, acquire keys, generate credentials or enable an
operator action. Its typed results are detached metadata. They confer no parent
custody, current decision time, encryption permission, readiness or right to
release an outer resource.

The original worker must retain the advisory guard on its dedicated connection.
The control adapter refuses that session as a transaction connection. The outer
authority connection and shared sequential registration/time/reservation
connection remain distinct from the guard, within the existing four-connection
allocation. Waiting requests must hold none. No transaction connection or
bookkeeping operation may be substituted for the original guard.

The finite original context is retained, with each operation capped by its
original remaining time and the existing five-second dependency bound. Connection
identity, role, flush settings, transaction state and exact result shapes are
checked; none substitutes for the parent's complete retained native admission.
There is no automatic retry, reconnect, missing-row initialization or later-query
reconciliation of an uncertain operation.

## Fixed operations and provision-to-restart ordering

| Operation | Fixed database work | Meaning and limits |
| --- | --- | --- |
| Fresh registration | Refuse existing application state, then insert anchor, watermark, fresh key lifetime and zero ledger in immediate-FK order inside one Read Committed transaction | Bookkeeping only; key-file durability and full catalog/native admission must precede its eventual product caller. A committed registration is not a provisioned account. |
| Time advancement | Invoke only the admitted `advance_time` function with exact environment/account and UTC pair; require exactly the matching returned row | Its confirmed transaction preserves the floor independently of outer rollback. Returned time is metadata, not the live parent time-use gate. |
| Encryption attempt | Invoke only the admitted `reserve_attempt` function with exact environment/account/key; require one ordinal in 1–16,777,216 | A consumed count is never refunded. A returned ordinal cannot construct or copy a Seal permission. |
| Restart control load | Lock the original account anchor `FOR UPDATE` first, then reload installation, account/key/bootstrap-history and watermark control metadata in that transaction | Missing or registration-only state refuses. This is not complete IAM/STS/audit/endpoint hydration and cannot start a service. |

Environment and key IDs retain their exact nonzero 16 bytes. Account IDs retain
twelve ASCII digits, including leading zeroes. Allocation generations/floors
retain all eight big-endian bytes across the full uint64 range. UTC remains an
exact seconds/nanoseconds pair; no database clock, `UnixNano` narrowing, rounding,
clamping or session-expiry renewal is introduced. The immutable original
bootstrap lifetime is preserved even when its live user was previously deleted;
normal restart never recreates it.

Registration checks all seventeen non-manifest application relations for
existing rows, rather than inferring freshness from a missing account or
profile. The installation row is required compatibility metadata, not account
state and not native catalog proof. The source inventory digest comes from
reviewed build input; a database cannot choose the expected digest.

## Acknowledgements and uncertainty

Successful statements and returned rows are provisional. A transaction needs
the exact original `COMMIT` command acknowledgement and idle transaction state;
`pgx.Tx.Commit() == nil` alone does not supply that exact tag. Before commit
entry, a definite abort requires a positively confirmed original rollback.
After commit entry, missing/invalid acknowledgement is sticky unknown. No
rollback or later read rewrites that outcome into success or a safe replay.

A positive commit followed by context/owner loss is committed but unusable;
results and secrets must be suppressed without claiming that state rolled back.
The worker still owns connection/transport cleanup, server/session obligations
and original child/pipe joins. Adapter return, local connection close or
`CleanupDone` alone cannot release the parent's environment lock. Unknown cleanup
retains the original resources and requires shutdown.

## Remaining usable-product path

The current private worker IPC and pre-decode framing admit the dedicated guard
only. They do not expose these transaction operations. Composition needs fixed
transaction-purpose routing, exact bounded request/result streaming and owned
connection slots before any product invocation. Do not send a full state snapshot
through the old guard envelope: admitted policy documents and lifetime histories
can exceed its bounds. Every projection needs explicit field, row and aggregate
limits, with overflow refused before decoding or allocation.

Complete locked identity/policy/trust/credential/session/history, audit and
endpoint loading and their cross-row validation remain required. A startup
snapshot cannot replace the account-locked reload for every API decision.
M1 `identity.New` is unsuitable for hydration because it creates bootstrap state
and a pagination key; its developer behavior remains unchanged.

The native catalog baseline remains null and activation continues to refuse.
Parent-owned key durability, one-use reservation/Seal and live clock gates,
atomic outer state/audit creation, certificate/profile publication, steady
service lifetime and command integration remain separate unfinished product
work. Native, database, worker-child and aggregate qualification remain unrun.
The consumed C0 demonstration is not repeated and proves no durability.

The later [bounded restart source continuation](durable-restart-composition-v1.md) supersedes the guard-only IPC and incomplete-hydration source status above. This control checkpoint and its historical validation scope remain preserved; later source composition supplies no native acceptance.
