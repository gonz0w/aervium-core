# M2 durable reservation v1 — planned native Test Design

Status: Proposed with the [reservation contract](reservation-contract-v1.md),
under [Core #199](https://github.com/gonz0w/aervium-core/issues/199) and parent
[schema/payload gate #110](https://github.com/gonz0w/aervium-core/issues/110).
These are planned test cases, not executed evidence or new global requirements.
They refine the already approved [Test Design](TDD.md) and M2-KEY-003.

Use synthetic disposable environment/account/key/record IDs and secrets in a dedicated
patched FreeBSD PostgreSQL fixture with the exact admitted driver/daemon/dependency
sources. The future initial-DDL/role/function version must be reviewed before native
SQL installation. Effective flush settings, ownership, four-connection budget and
fixture/listener/process/key/baseline cleanup belong in the exact-candidate receipt.
No personal database, host key/ring or live service may be used.

| Case | Observable acceptance under M2-KEY-003 and related requirements |
| --- | --- |
| R01 — first capacity | Fresh registered count 0 becomes 1 in a confirmed separate transaction; exactly one Seal is reachable only afterward |
| R02 — final capacity | 16,777,215 becomes 16,777,216; that last attempt is permitted once; the next call rejects without Seal |
| R03 — invalid/exhausted state | Missing/duplicate/orphan/cross-context row, null/negative/over-cap count or unknown manifest rejects without repair, upsert, Seal or secret output |
| R04 — shared key budget | Interleave all five purposes and distinct records under one key; each Seal call consumes one shared count, with no purpose/record/process reset |
| R05 — atomic competing update | Two independent reservation fixture connections contend at cap minus one; exactly one committed increment is observed and the other rejects; no over-cap or lost update; fixture is not multi-writer runtime support |
| R06 — separate ownership | Outer transaction holds account FOR UPDATE; the reservation touches only its pre-existing ledger row and commits while that anchor remains held. Inspect locks and exercise actual function/trigger/FK bodies; no hidden account/catalog wait cycle |
| R07 — registration visibility | An uncommitted registration is unavailable to the second connection and rejects; separately confirmed staged registration works only under offline ownership and never switches active authority |
| R08 — definite rollback | Abort before reservation COMMIT begins; no increment persists, no Seal runs and no public allocation is automatically retried |
| R09 — reservation ack lost, committed | Sever acknowledgement after confirmed server-side commit barrier; increment remains, client cannot Seal/read back a permit/replay, connection cleanup or shutdown classification is confirmed |
| R10 — reservation ack lost, uncommitted | Independently establish definite server-side abort after client uncertainty; old count remains, abandoned operation still cannot Seal. This is no decrement/refund or blind retry |
| R11 — crash before/after reservation commit | Kill isolated writer at deterministic barriers; recover actual committed count, never a cached permit. No resurrected encryption permission or unacknowledged ciphertext/result |
| R12 — post-commit custody/context/cancel failure | Change held ownership/typed purpose/record/key binding or cancel/close at the pre-Seal barrier. Capacity stays consumed; no Seal, result or copied permit repair |
| R13 — one-use copies/overlap | Race controlled copies/close against consuming the private shared state; at most one actual wrapper call, fixed context/key/ordinal, all operations joined, no reusable public ticket |
| R14 — entropy/seal process failure | Confirm reservation before isolated fatal entropy/Seal-failure process; count survives, no nonce substitution, recoverable-error promise, plaintext capture or automatic replay |
| R15 — outer rollback/ack ambiguity | After Seal, inject outer rollback and separately sever identity COMMIT acknowledgement. Reservation remains; ciphertext/audit are all committed or neither, and unconfirmed success exposes no one-time secret |
| R16 — restart/decrypt | Restart under same active key/count, then continue increasing. Open authenticated retained envelopes at exhausted capacity without increment; invalid context/key/custody still rejects |
| R17 — offline rotation | Durably retained old/new ring precedes confirmed new-key registration; reserve under the staged new key before atomic re-encryption/active switch. Failure preserves all-old/all-new identity set, old budget and unused registered-key history |
| R18 — isolated restore | Restored source count/material never grants destination sealing. Fresh key/material/ID starts its own ledger after admitted reset; old keys are decrypt-only and old public authority stays invalid |
| R19 — roles/migration | Actual runtime grants reject arbitrary counter insert/delete/reset/decrement/UPDATE and DDL; admitted runtime/offline callers have only their reviewed increment access. PUBLIC/untrusted-search-path attempts fail; compatible migration preserves counts/bindings and incompatible startup rejects |
| R20 — resource/redaction/recovery | Exhaust the admitted pool/deadline/cleanup and reviewed catalog/history capacity boundaries without extra connections, pruning/reset, readers or held transaction leaks. Count the dedicated guard, outer transaction, reservation, export/reconciliation and external utilities within four connections; never borrow the guard. Unconfirmed cleanup retains shutdown/ownership; fixed categories contain no plaintext, key/ring, raw SQL, bound args or one-time credential |

R04/R12/R13 link M2-PAYLOAD-002; R08–R15 link M2-CRASH-001/002 and
M2-AUDIT-001; R16 links M2-STATE-002; R17 links M2-ROTATE-001/002; R18 links
M2-RESTORE-002; R19 links M2-UPGRADE-002; R06/R07/R20 link M2-OPS-001/002.
These links do not complete those broader scenarios.

Use controlled server/driver/process barriers and independent persisted-state
inspection to identify commit order, not sleeps or a successful later count read.
Mocks/portable components can test arithmetic and sticky one-use state only.
Document exact compiled/named inventories, actual passes, platform/fixture skips,
failed candidates and precise source/package/build/runtime correspondence limits.
Never report a planned row, sent signal or merged component as native acceptance.
Run focused relevant component/fault checks during development; batch full native
public/client/recovery qualification at the first-slice checkpoint. Preserve the
existing signing/identity/persistence/crypto CI gates when implementation is added.

The design-only PR runs foundation/link/lint/tooling/secrets checks, with no native
run, crypto execution or database reservation acceptance claim. Future implementation
must attach its own candidate-specific receipt. AWS and measured AMD64 performance
remain deferred; this test plan requests no accounts, credentials or live services.
