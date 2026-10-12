# M2 bookkeeping schema — planned native Test Design

Status: Proposed, 2026-10-12, with [the bounded physical candidate](bookkeeping-schema-v1.md).
Review: [Core #205](https://github.com/gonz0w/aervium-core/issues/205).
Parent: [Core #110](https://github.com/gonz0w/aervium-core/issues/110).
Authority: [TDD](TDD.md), [reservation R01–R20](reservation-test-design-v1.md) and
[time T01–T16](time-state-test-design-v1.md). These rows are planned refinements,
not passing evidence, new global requirements or permission to install SQL.

After maintainer admission, use a synthetic disposable FreeBSD PostgreSQL fixture
with admitted exact packages/driver/source, peer mapping, effective flush settings,
held ownership and no live/customer state. Future SQL extraction/installation and
canonical catalog/ACL/owner/trigger verification need their own reviewed fixture
implementation; copying document snippets into an existing database is prohibited.

| Case | Observable acceptance and requirement links |
| --- | --- |
| B01 — exact relation admission | Enumerate all four relations, columns, types, non-null/bounds, indexes, PK/unique/immediate FK definitions, owners, ACLs and two exact function bodies/settings. Missing/extra/changed trigger, rule, RLS policy, overload, version or object rejects without repair. M2-STATE-002/UPGRADE-002 |
| B02 — context bytes | Reject zero/15/17-byte environment IDs, 11/13-byte accounts, non-ASCII digits and duplicate/different singleton contexts; round-trip a leading-zero account exactly. Child wrong-context/orphan IDs fail FK admission. M2-STATE-002/OPS-001 |
| B03 — lifetime history | Reject zero/short/long key IDs, duplicate key IDs/slots and slots 0/4097. Admit all 4,096 distinct slots; the next registration fails without deletion/reset/new staged ring. Measure storage and admission memory/time; distinguish 16 retained key materials from history. M2-KEY-003/OPS-001/002 |
| B04 — incomplete provisioning | A catalog without ledger, anchor without watermark or uncommitted registration is not runtime capacity/time authority. Reject before result/Seal/listeners; no INSERT/upsert/repair. Separately confirmed complete offline registration is a positive control. M2-STATE-002/KEY-003/TIME-001 |
| B05 — bounded increment | Counts 0 and cap-minus-one return 1 and cap respectively; exhausted, absent, null and wrong bindings return no usable row; negative/over-cap stored values fail constraints. Every successful row preserves exact binding; confirmed COMMIT alone makes it usable. M2-KEY-003 |
| B06 — exact watermark | Preserve epoch zero, maximum seconds/nanoseconds and arbitrary subseconds. Equality returns the same pair; forward seconds/nanoseconds advance; regression, out-of-range/null/missing/wrong context reject without mutation. No timestamp/microsecond/float conversion. M2-TIME-001 |
| B07 — real service privileges | Peer-mapped service can SELECT and lock the anchor and execute only the two intended bookkeeping functions. Direct counter/time UPDATE, identity/slot UPDATE, INSERT, DELETE, TRUNCATE, schema/object CREATE, ALTER, owner transfer, role assumption and grant escalation reject. No-op singleton UPDATE is the explicitly permitted control. M2-OPS-001/KEY-003/TIME-001 |
| B08 — definer isolation | Inspect executor NOLOGIN/flags, absent service membership, narrow column ACLs and no schema CREATE after ownership transfer. PUBLIC/unrelated role execution fails. Untrusted caller search_path and temp objects cannot redirect the qualified bodies/built-ins; temporary installer permissions and default PUBLIC EXECUTE are absent at COMMIT. M2-OPS-001/UPGRADE-002 |
| B09 — held outer anchor | Hold actual outer FOR UPDATE, call each function on the separate sequential bookkeeping connection, and positively commit while the anchor is still held. Inspect real locks/FK triggers/blocking and prove no referenced identity was modified by the outer operation; no hidden parent-lock cycle. M2-KEY-003/TIME-001/OPS-002 |
| B10 — controlled contention | Within a four-connection fixture allocation (guard, held outer, two bookkeeping contenders, no exporter), contend for the final attempt: exactly one increment commits. Contend equal/increasing/regressing time pairs with deterministic server barriers and check actual final state/predicate recheck. This is a fixture stress case, not two-bookkeeping runtime support. M2-KEY-003/TIME-001 |
| B11 — rollback/uncertain acknowledgement | Confirm definite pre-COMMIT rollback separately from lost committed/uncommitted acknowledgements. Neither provisional result nor later read repairs an abandoned permission. Confirm connection cleanup or sticky shutdown/ownership, no replay/refund, independent floor/count survive outer failure. M2-CRASH-001/002 |
| B12 — sequential connection budget | Account for guard, outer, one sequential time/reservation and optional exporter/reconciler plus external utilities within four. No overlapping time/counter transaction, borrowed guard, fifth connection or extended operation budget. Cancel/connection-loss paths join and release or retain ownership for shutdown. M2-OPS-002 |
| B13 — offline history transitions | Fresh key/ring precedes separately committed registration; activation is later atomic state. Abandoned registration and removed material retain immutable slots/counts. Rotation/migration preserve history/floor; restore uses an unused fresh-material slot and mandatory fresh authority. Exhaustion rejects without resetting history. Broader operator fixtures remain required. M2-ROTATE-001/002/RESTORE-002/UPGRADE-002 |
| B14 — receipt and teardown | Record exact DDL/function/catalog/ACL hashes, package/options/driver/source, named inventory, actual passes/failures/skips, budgets and fixed redacted categories. Verify all connections/processes/listeners/fixture roles/files removed and baseline restored; no secrets, host inventories or raw bound SQL in public artifacts. M2-OPS-001/002 |

Use controlled server/driver barriers and persisted-state inspection, not sleeps,
sent signals or mocked COMMIT success. Preserve the separate R/T native, Seal,
clock, session/TLS, public/audit and operator gates; B cases cannot substitute for
them. Even installed catalog tests do not prove private one-use cryptographic
permission, live custody, power-loss durability, full schema or release acceptance.

The current design PR runs repository foundation/link/lint/tooling/secrets checks
only. No B/R/T native case is executed. No runtime module, workflow or tracking
automation is added. AWS comparison and measured AMD64 performance remain deferred;
no account/credential/live-service setup is requested.
