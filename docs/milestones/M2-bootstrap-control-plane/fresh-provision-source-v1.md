# Finite atomic first-account source composition

This connects the adopted [operator stage order](operator-contract-v1.md) to the
fixed same-identity database worker. It changes no schema, grants, key format,
native admission or execution authority. Refs [Core #111](https://github.com/gonz0w/aervium-core/issues/111),
[#112](https://github.com/gonz0w/aervium-core/issues/112) and
[#114](https://github.com/gonz0w/aervium-core/issues/114).

## Original attempt and retained transaction

The original installer must first durably publish its wrapping-key file, then
positively acknowledge its own independent registration. Both parent and child
remember that exact operation's binding/key. Reading existing registration rows,
a new process or a caller boolean cannot resume an orphaned bootstrap. Native
catalog admission remains compiled unavailable before any transaction execution.

The fixed private `F` route has three normal stages and one explicit abort:

| Stage | Actual fixed source work | Acknowledgement |
| --- | --- | --- |
| Begin | Check original installer session, begin Read Committed, lock account anchor first, validate exact manifest/registration and all other application tables empty | Uncommitted stage only; original outer transaction remains owned |
| Prepare | Validate bounded ciphertext/public metadata and successful provision audit pair; insert all fixed bootstrap/history/key/endpoint/account/audit/export rows; fully hydrate and compare exact persisted bindings | Uncommitted stage only; no COMMIT or result delivery |
| Commit | Recheck same locked anchor and exact independently confirmed watermark, check prepared certificate lifetime, require exact COMMIT/idle/live acknowledgement | Committed detached state only after positive confirmation |
| Abort | One exact original ROLLBACK/idle/live acknowledgement | Definite abort; no retry, registration refund or key reuse |

Parent material generation and four separately reserved, guarded Seals must occur
after Begin while this original outer transaction is held. Independent time and
reservation work uses the already owned shared bookkeeping connection; neither
relocks the anchor. After Prepare, only fresh time confirmation and Commit/Abort
remain; another reservation cannot change the prepared state's attempt metadata.
The parent must independently own keys, time and each actual one-use Seal. This
SQL/IPC source cannot manufacture those permissions or accept plaintext/keys.

The fixed initial account contains bootstrap user `bootstrap` at `/`, one active
IAM key, the existing supported M1 bootstrap action policy, three endpoint
lifetimes, CA then leaf certificates, three encrypted endpoint rows, active
account/endpoint state and a canonical successful provision attempt/result pair
with exact pending export counters. No caller-selected role, policy, name, slot,
SQL, imported identity or state repair exists.

## Bounds and cleanup

All stages retain the same original at-most60-second action. Every SQL dependency
has at most5 seconds and original remaining time. A positively completed stage
may cancel its completed dependency while awaiting parent work; it does not renew
the action. An expired/incomplete dependency cannot obtain a fresh rollback
budget. Ordinary controller operations refuse while its outer stage is active.

Private protocol4 rejects versions1/2/3. Each `F` command consumes two of the same
64 guard checks. Before encoding, every variable field has a fixed cap; before
decoding, the canonical JSON payload length must be 1–65536 bytes. The fixed field
envelope fits that cap. No new connection slot is allocated beyond the original
guard, outer and shared bookkeeping connections; the fourth slot stays reserved.
Committed state streams through the existing bounded typed record transport.

Partial outer ownership is rooted before final guards/output. A definite rollback
is preserved rather than retried or relabeled unknown. Missing commit/rollback,
late/changed sources, protocol/pipe/child/connection uncertainty retain original
ownership and require shutdown. Graceful close attempts an active outer abort
before auxiliary connections join and releases the guard last. No automatic
successor, reconnect, cleanup budget or secret replay is introduced.

## Remaining usable-product boundary

This is intended-production SQL and private command source, not a runnable
provisioning command. Original-root key creation/fsync and exclusive one-time
profile publication, actual generation/Seals, full positive admitted CA/leaf and
database/native qualification remain open. No worker/DB/crypto/native operation is
executed for this continuation, and no command is enabled.

Two source architecture decisions are still pending rather than silently adopted:

1. Sustained service ownership must retain the same sources/keys/locks/worker
   through startup, running and one shutdown, with distinct bounded per-operation
   protocol accounting. The finite60-second/64-check owner cannot be renewed.
2. Root key/profile publication needs independently checked installed writer UID
   and private primary GID. The current local-identity contract expressly rejects
   root before its fixed read-only `getent` observation sequence, and the operator
   amendment permits only database children. Configuration or a target directory's
   GID cannot substitute for the complete installed/libc identity check. The
   recommended amendment is to let the same original root installer use that
   already retained, fixed, read-only helper sequence before effects, under its
   unchanged custody/output/deadline/one-child/join limits and without UID/GID
   switching. This is a source-design recommendation only; no helper execution,
   account change or trust change is authorized by this document.

The [validation scope](../../testing/M2-fresh-provision-source.md) preserves the
distinction between pure source checks and all unrun product acceptance gates.
