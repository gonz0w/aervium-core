# M2 identity-state schema — planned native/public Test Design

Status: Proposed, 2026-10-12, with [the physical candidate](identity-state-schema-v1.md).
Review: [Core #207](https://github.com/gonz0w/aervium-core/issues/207).
Parent: [Core #110](https://github.com/gonz0w/aervium-core/issues/110).
Authority: approved [TDD](TDD.md), [M1 semantics](../M1-compatibility-identity/operation-scope.md),
[payload integration](secret-payload-format-v1.md), [bookkeeping B01–B14](bookkeeping-schema-test-design-v1.md),
[reservation R01–R20](reservation-test-design-v1.md) and [time T01–T16](time-state-test-design-v1.md).
These are planned refinements, not executed evidence or permission to install SQL.

After complete applicable admission, use synthetic isolated native PostgreSQL
fixtures and the exact reviewed driver/DDL/catalog/grants. Core owns native,
transaction/fault/codec/operator evidence; Conformance independently exercises
public behavior without importing Core internals. Record actual sources, packages,
flush settings, peer/owner mapping, named inventories, budgets and teardown.

| Case | Observable acceptance and requirement links |
| --- | --- |
| I01 — catalog shape | Verify all seven exact relation/constraint/index/FK definitions, UTF8 encoding, deterministic C collation, final owners/ACLs and manifest; reject missing/extra/unknown objects without repair. M2-UPGRADE-002/STATE-001 |
| I02 — lifetime history | Reject wrong type/prefix/length, zero/short/long generation and secret IDs, duplicate public/generation/secret/history identities and slots outside 1–65,536. Delete/recreate live objects without deleting or reusing registry entries. Fill history and reject next allocation before Seal/delivery; measure resource admission at cap. M2-STATE-001/AUTH-003/KEY-001/OPS-001 |
| I03 — generation floor | Round-trip unsigned values 0, 1, 2^63−1, 2^63, 2^64−1 as eight BE bytes; zero only floor, checked exhaustion, no float/signed/numeric coercion. Verify user/role encoded generation prefixes. Start rejects floor below committed retired/live maximum; new committed generation exceeds it. Live-process aborted gaps survive that lifetime; restart's explicit committed-floor boundary is preserved without hidden old authority, failed-proposal IDs in committed audit/export, or a new independent transaction. M2-AUTH-001/STATE-001/CRASH-002 |
| I04 — names/order | Preserve mixed display case, reject same-kind case duplicates, allow distinct user/role namespaces, restore public bytewise list order. Stored CreateUser/Role names remain ≤64; other UserName inputs still admit 65–128 before target lookup. Check path ASCII/slash boundaries and Description absence/empty/Latin-1/rune limits. M2-STATE-001/COMPAT-001 |
| I05 — live quotas | Exactly 100 users including bootstrap, 100 roles, two IAM keys/user, ten policies/principal and 1,000 sessions globally across different roles. Deterministic competing allocations cannot exceed slots/quotas; repeated session names remain allowed. History slots are distinct from reusable live slots. M2-AUTH-003 |
| I06 — policy bytes/aggregate | Preserve original whitespace/escape/UTF8 spelling and URL-encoded retrieval; reject unknown/duplicate grammar and version. Recompute non-whitespace rune size; exact 2,048 user / 10,240 role aggregates and 2,048 trust limits survive rejected replacement/restart. A SQL-valid inconsistent size/document fails admission. M2-STATE-001/AUTH-002 |
| I07 — old trust after recreation | Bind raw trust ARN to old immutable user ID; delete user with no keys/policies while retaining another role's trust binding. Recreate same name/path/ARN with fresh ID; old direct allow and deny bindings do not match it. Restart never resolves old ARN against current names. Root delegation/identity allow/explicit deny and ExternalId behavior stay unchanged. M2-STATE-001/AUTH-002 |
| I08 — complete trust binding | Exercise bounded binding-slot/ordinal ceilings and reordered, missing, extra, mismatched root/user, unknown ordinal/contract and inconsistent repeated-ARN bindings. Reject entire role before listener/decision; no partial repair. Preserve original statement/principal order and duplicate entries. Trust replacement plus bindings/audit is atomic. M2-AUTH-002/PAYLOAD-002 |
| I09 — IAM credential authority | Pause after provisional signing lookup; deactivate/delete/recreate credential/user, then locked reload must reject stale ID/generation/status. Secret/ciphertext binds exact context/registry record and never moves to another owner. Normal restart retains active/inactive keys without replacement disclosure. M2-AUTH-001/STATE-001/KEY-001 |
| I10 — exact session authority | Retain original issue/expiry subseconds/hash/name/role ID; equality expires and restart never extends lifetime. Duration defaults/request/current role limits match M1. Source-key deactivation and user deletion do not revoke issued role sessions; later role-policy changes affect authorization. No plaintext token retained. M2-STATE-002/TIME-001/AUTH-002 |
| I11 — role deletion/sweep | Delete every role-owned session secret/live row and trust binding atomically before role deletion, while inline policies still cause DeleteConflict. Same-name role recreation cannot revive sessions. Locked expiration sweep retains history/floor; diagnostic/status reads do not sweep. M2-STATE-002/AUTH-002/AUDIT-001 |
| I12 — envelope completeness | Exactly one 106-byte authenticated payload-v1 signing envelope per live credential; malformed header/version/purpose/key/context/record/tag/frame and missing/extra secret rows fail admission. SQL shape alone is no key permission; confirmed private owner/time/attempt boundary is required before Seal. Dump/WAL/log scans exclude known plaintext/signing/token/wrapping material. M2-KEY-001/003/PAYLOAD-002/OPS-002 |
| I13 — state/audit/commit faults | Deterministic failure before insert, audit capacity and during COMMIT proves registry/floor/live/policy/trust/ciphertext/audit all-or-none. Independently confirmed time/count remain consumed. Lost outer acknowledgement or post-commit delivery gate suppresses secrets and automatic replay; metadata/revocation recovery handles undelivered allocation. M2-AUDIT-001/CRASH-001/002 |
| I14 — service/offline privileges | Actual service can only admitted SELECT/INSERT/live DELETE/column UPDATE, including FK-required deletion order. It cannot rewrite IDs/generations/owner/time/hash/history/active key/ciphertext, bootstrap, TRUNCATE/DDL or assume owner/offline roles. Bookkeeping executor cannot access identity tables. Trusted offline grants preserve bindings under separately admitted workflows. M2-OPS-001/UPGRADE-002 |
| I15 — rotation/restore/migration | Rotation keeps payload meaning/record IDs and generations, new attempts/key activation atomic. Restore preserves authenticated history/floor, rejects capacity reset, invalidates all old credentials/session/CA/cursors and issues fresh bootstrap within key quota. Compatible migration preserves bytes; unknown format rejects before serving. Missing bootstrap live row requires explicit operator review, never normal-start repair. M2-RESTORE-002/ROTATE-001/UPGRADE-002 |
| I16 — independent public/evidence | Run relevant retained 23-operation fields/errors/pagination and durable restart/concurrency cases on one reviewed candidate; preserve M1 developer reset and separate historical inventories. Record all failures/skips, budgets and confirmed connections/process/listener/fixture cleanup. Native relational receipts do not close public/operator/resource/release gates. M2-COMPAT-001/BUDGET-001/OPS-001/002 |

Use server/driver/clock/operation barriers and independent committed-state inspection,
not sleeps or mocked acknowledgements. Keep the dedicated guard, outer authority,
shared sequential bookkeeping and optional export/reconciliation within four
connections, with the admitted deadlines and shutdown retention on uncertain cleanup.
No full native/client/fuzz checkpoint is requested by this design-only PR.

Current validation is repository foundation/link/lint/68 tooling regressions/secrets
only. All I/B/R/T native and public cases remain planned; existing isolated codecs
and historical M1 receipts keep their own exact scope, failed/skipped limits and
revisions. Full schema/runtime and M1/M2 release gates remain open. No AWS calls or
AMD64 machine setup while those workstreams are deferred.
