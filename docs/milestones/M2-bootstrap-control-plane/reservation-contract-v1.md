# M2 durable wrapping-key attempt reservation — v1 candidate

Status: Admitted by maintainer merge of [Core PR #200](https://github.com/gonz0w/aervium-core/pull/200),
revision `7f1f12826468cbb4a99cda89b187268e043e31ec`, 2026-10-12.
Owner @gonz0w; original candidate 2026-10-11.
Review: [Core #199](https://github.com/gonz0w/aervium-core/issues/199).
Parent: [schema/payload admission #110](https://github.com/gonz0w/aervium-core/issues/110).
Requirements: M2-KEY-003, M2-PAYLOAD-002, M2-AUDIT-001, M2-CRASH-001/002,
M2-RESTORE-002, M2-ROTATE-001/002, M2-UPGRADE-002 and M2-OPS-001/002.
Authority: approved [EDD](EDD.md), [Test Design](TDD.md),
[ADR-0003](../../adr/0003-m2-durable-identity-transactions.md),
[ADR-0004](../../adr/0004-m2-local-key-custody.md), admitted
[key/envelope v1](key-envelope-format-v1.md) and
[typed payload v1](secret-payload-format-v1.md), with the admitted ownership and
connection budget in [config/target v1](config-target-contract-v1.md).

Maintainer merge admits only this bounded reservation contract. It neither
installs DDL nor approves the complete schema, database roles/SQL bodies,
operator commands, product Seal path or runtime. Those implementations require
reviewed physical schema/privileges and relevant native evidence. Until then,
`internal/secretformat` remains a read-only envelope component with detached
plaintext encoders; there is no production Seal API.

## Key lifetime, binding and representation

The already approved cap is **16,777,216 = 2^24 attempted encryptions per wrapping
key**, across all five purposes and every secret record. Count attempts, including
failed sealing or later identity rollback, rather than successful ciphertext
rows. Do not allocate a cap per purpose, record, process, restart or rotation run.
Opening an authenticated envelope consumes no reservation and remains subject to
its admitted custody/context/payload checks even when that key's cap is exhausted.

One authoritative ledger row belongs to one immutable wrapping-key lifetime:

| Logical field | Required initial-DDL representation and invariant |
| --- | --- |
| Environment | Nonzero opaque 16-byte ID, stored as exactly 16 binary bytes |
| Account | Exactly 12 ASCII decimal bytes, including leading zeroes; no numeric/locale conversion |
| Wrapping-key ID | Nonzero opaque 16-byte ID, stored as exactly 16 binary bytes |
| Attempts consumed | PostgreSQL `integer`, non-null, inclusive range 0–16,777,216 |

The three identity fields jointly identify exactly one row and bind to the
reviewed environment/account/key catalog through matching immutable ownership
constraints. The full DDL must reject duplicate/orphan/cross-context rows and
unknown manifest versions. No raw key, key-derived fingerprint, purpose, record,
nonce, plaintext, returned ciphertext, caller ticket or outcome refund is stored
in the counter row. Account IDs retain their exact admitted textual bytes.

Counter zero is permitted only when a freshly generated key lifetime is first
registered. It is not a repair default for absent/corrupt/unknown rows. The key
ID and material are immutable; a new ID cannot relabel old material to reset its
budget. Fresh provisioning, rotation and restore generate new material and IDs
with the admitted cryptographic random source. Match material privately against
the retained ring when admitting a new key; do not export a key digest as proof.
A copied ring or imported key is not a fresh production sealing lifetime.
This local contract does not establish global key-material uniqueness across
independently installed environments; intentional out-of-band key cloning is
outside its trusted installer boundary and is unsupported.

Never decrement, delete/recreate or reset an existing lifetime's count. Retain its
ledger/catalog identity as a tombstone when it becomes decrypt-only or its material
is later removed under a reviewed retention workflow. Normal restart uses the same
active key and committed count. A compatible migration preserves these bindings
and counts exactly; unknown/incompatible formats reject rather than reset them.
The contract version here is 1; the complete database schema version and physical
relation/function/constraint names remain unassigned until the initial-DDL review.
The retained key ring's 16-key bound is not a lifetime bound on ledger history.
Initial-DDL/operator review must bound catalog/history storage and admission
resources before registering another key; exhaustion fails closed without
pruning history, deleting an old ledger or resetting its count.

## Registration precedes the outer transaction

The reservation connection can see only committed metadata. A key and zero-count
row created solely in the outer identity transaction cannot authorize reservation
on another connection. Provisioning/rotation must therefore stage the new immutable
catalog/ledger rows in a separately confirmed registration transaction **before**
beginning the outer identity transaction and acquiring its account-row lock.

This preparation is offline: writer stopped, admitted environment/session ownership
held, key ring durably written and revalidated first. Registration establishes
bookkeeping only; it does not select the active key, alter identity/audit authority
or authorize an encryption. An abandoned registered key retains its count and is
not automatically reused, deleted or made active. Uncertain registration stops the
offline action for explicit inspection; it is not silently retried as a zero row.
Actual provisioning/rotation command ordering and recovery remain their own gates.

Ordinary runtime sealing selects the already active key from the locked authoritative
state. Rotation selects its previously registered new key through the admitted
offline action, while old ciphertext and active-key metadata remain unchanged
until their later atomic transaction commits. It must not require the new key to
be active already, or temporarily switch active metadata to obtain capacity.
Restore uses fresh registered destination key material; source/retained keys are
admitted for decryption only and never receive restored-state sealing authority.

## Separate transaction and lock order

The parent operation first holds its live identity/config/key/target/session
ownership and the one in-process state-transaction slot. It acquires the persisted
account anchor `FOR UPDATE`, then reloads authorization and selects the exact
proposed secret's environment/account/record/purpose/key context. Newly allocated
record IDs are authoritative proposed operation metadata, not IDs taken from
untrusted envelope bytes or public arguments.

For each actual Seal attempt, use one separate admitted connection and one bounded
Read Committed transaction. The operation keeps account ownership while waiting;
waiting API requests hold no connection. The four-connection EDD/config bound
allocates one dedicated session-guard connection, one outer authority connection,
one reservation connection and at most one export/reconciliation connection.
Retain the guard independently through ordered shutdown; never borrow it for a
reservation or return it to the pool. External native utilities count too, and
offline workflows must allocate their connections explicitly. Reconciliation
requires available capacity and confirmed cleanup of any uncertain connection.
No connection is created to bypass exhausted pool capacity or ownership admission.

The reservation transaction updates **only one pre-existing counter row**. Its
atomic operation matches the exact three-field binding and `attempts < 16777216`,
then changes attempts by exactly one and returns the new ordinal. Range/binding
validation precedes arithmetic; the only valid result is one ordinal in
1–16,777,216 from exactly one matching row. Missing, exhausted, invalid, duplicate
or mismatched state rejects with no Seal. Never use a cached count, sequence,
`MAX + 1`, caller integer, upsert, range/batch allocation or deferred refund.

The reservation transaction neither locks/relocks the account anchor nor writes
identity/audit/key-catalog/active-key rows, changes foreign-key identities, inserts
missing rows or installs schema. Do not acquire the counter row in the outer
transaction. This avoids a cycle where the outer connection waits for a reservation
that itself waits for that connection's account/key row. Initial-DDL review must
inspect triggers, foreign-key actions and functions for hidden locks; merely using
two connections is not a lock-order proof. Native tests must inspect actual locks
and show the current outer transaction has not modified the counter's referenced
catalog identity in an uncommitted way.

PostgreSQL documents rechecking an `UPDATE` predicate after a conflicting updater
commits under [Read Committed](https://www.postgresql.org/docs/18/transaction-iso.html#XACT-READ-COMMITTED).
This supports the bounded increment proposal; it does not prove Aervium's protocol.
The [row-lock conflict table](https://www.postgresql.org/docs/18/explicit-locking.html#LOCKING-ROWS)
explains why reacquiring an anchor on another connection can block.

Require effective `fsync`, `full_page_writes` and synchronous local commit, as in
the EDD. The [PostgreSQL WAL settings](https://www.postgresql.org/docs/18/runtime-config-wal.html)
document the flush controls. A returned ordinal from the update is still provisional:
**only a confirmed reservation COMMIT grants capacity**. Validate exactly one result
and a positive acknowledged commit; a successful statement, sent COMMIT, reader
EOF, cancelled context or subsequent count read is not that acknowledgement.

## One-use sealing boundary

After the separate commit is confirmed, revalidate the still-live parent owner,
authorization and exact typed payload/context before attempting Seal. Any new
failure consumes the committed capacity and ends that attempt. Do not hold a
reservation database transaction or pipe reader through cryptography.

The future implementation keeps a private shared one-use state bound to that
operation's live owner, exact context, retained key material and confirmed ordinal.
No public/exported reservation ticket, count-to-permission constructor or caller
callback may invoke arbitrary encryption. Copies cannot create another attempt;
consumption occurs immediately before the one random-nonce AEAD Seal call. A failed
validation, cancellation, closed owner, panic or uncertain parent outcome cannot
repair or transfer that state. An ordinal returned to a diagnostic or recovered
from a later query is detached metadata and grants no permission.

Product encryption must be reachable only through this integrated boundary; the
existing encoders and `KeyRing.Open` gain no unrestricted Seal method from design
approval. An isolated arithmetic/state component may be implemented after approval,
but it establishes no database confirmation or product encryption authority.
Using the Go random-nonce wrapper still supplies the nonce and counts one attempted
call. Fatal entropy failure remains an isolated-process test; do not replace that
source with a caller nonce or promise a recoverable error from the wrapper.

Only a separately confirmed **outer** identity/audit commit may make new ciphertext
and one-time credentials deliverable. Confirmed reservation commit grants an attempt,
not successful authorization, a completed identity mutation or permission to disclose
a credential. Reservation bookkeeping can survive an outer rollback without changing
identity/audit state, under ADR-0003; it does not need a pretend successful public
mutation audit record. Broader failed/pre-admission reporting follows the EDD.

## Failure, ambiguity and recovery

| Barrier/result | Counter disposition | Encryption/result disposition |
| --- | --- | --- |
| Reject before reservation transaction or no matching valid capacity | Existing count unchanged | No Seal, no reusable permission |
| Definite abort before reservation COMMIT begins | Uncommitted increment rolls back | No Seal; no automatic request replay |
| Lost/error/cancelled reservation commit acknowledgement | Database may retain old or incremented count | No Seal; discard the connection/permission and end this operation as unknown reservation outcome |
| Confirmed reservation commit, then validation/cancellation/crash | Increment remains consumed | No Seal or replay; a new admitted operation needs its own increment |
| Seal invoked, then panic/entropy/process failure | Increment remains consumed | No refund or promised recoverable ciphertext/result |
| Seal succeeds, then outer rollback | Increment remains consumed | No persisted identity ciphertext or secret delivery |
| Outer commit acknowledgement uncertain | Increment remains consumed; identity/audit may have committed | No secret delivery or automatic public retry; use existing explicit metadata/revocation recovery |
| Confirmed outer commit, response lost | Increment remains consumed; committed identity/audit retained | Never reconstruct/re-deliver the original one-time secret |

Do not decrement to compensate for an ambiguous transaction. If it actually
aborted, its old committed count simply remains; that is not an application refund.
Independent admission/readback can inspect the ledger's current committed state but
cannot revive the abandoned operation's permit or reconstruct a one-time secret.
A fresh explicitly admitted operation increments from the current valid count;
a reservation/Seal ambiguity never triggers automatic replay of the old request.

An unconfirmed reservation transaction cannot be returned to the usable pool while
it might still hold locks or execute COMMIT. Terminate its admitted connection,
confirm driver/connection cleanup or preserve the existing shutdown-required owner
classification, stop readiness/new work and retain environment ownership through
shutdown. Do not invent a new timeout or claim shutdown from a sent cancel/close.
Future implementation must use the already admitted operation/cleanup budgets.
Unknown reservation outcome and unknown identity outcome remain distinct private
operator categories; neither includes keys, plaintext, raw SQL or bound arguments.

The initial schema/role review must make the bounded increment the only counter
mutation path for admitted encryption callers, including an offline rotation
caller under its separately admitted role and ownership. Runtime grants must reject
direct reset/decrement/delete/insert, caller-supplied replacement counts and DDL;
this proposal grants no new access to migrator key material. Propose a narrowly
owned database function with restricted execution, no default PUBLIC grants,
qualified objects and a trusted fixed search path, rather than grant arbitrary
counter UPDATE. Exact function body/owner/grants and catalog relationships belong
to the full DDL review; no function is installed by this PR. PostgreSQL's
[security-definer guidance](https://www.postgresql.org/docs/18/sql-createfunction.html#SQL-CREATEFUNCTION-SECURITY)
provides that security basis. A range CHECK alone does not enforce monotonicity.
Trusted schema-owner/admin or root/writer compromise remains outside this profile;
this is no hostile-administrator tamper-proof ledger claim.

## Planned native Test Design and admission boundaries

The [reservation test matrix](reservation-test-design-v1.md) defines the review
cases. All are **planned**, including real PostgreSQL confirmation/locks/privileges,
crash/acknowledgement faults and one-use Seal/typed context/custody integration.
Portable state arithmetic, mocked commits, existing envelope vectors and source
review cannot qualify M2-KEY-003. Native process-kill/flush checks do not prove
physical power-loss durability or HA.

Approval does not complete #110's initial DDL, immutable identity/trust/generation
constraints, durable time watermark, schema/version manifest or certificate rows.
It does not close #112 durable state/audit delivery, #105 first-slice acceptance,
#106/#107 live ownership or backup/restore/rotation/runtime gates. No runtime
module/dependency, public API, runnable SQL migration, listener, VM or live system
change. AWS comparison and dedicated AMD64 performance remain fully deferred.
