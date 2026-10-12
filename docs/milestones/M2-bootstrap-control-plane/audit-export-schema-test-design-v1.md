# M2 audit/export schema — planned native/public Test Design

Status: Proposed, 2026-10-12, with [the candidate](audit-export-schema-v1.md).
Review: [Core #209](https://github.com/gonz0w/aervium-core/issues/209).
Parent: [Core #110](https://github.com/gonz0w/aervium-core/issues/110).
Authority: approved [TDD](TDD.md), [identity I01–I16](identity-state-schema-test-design-v1.md),
[bookkeeping B01–B14](bookkeeping-schema-test-design-v1.md),
[reservation R01–R20](reservation-test-design-v1.md) and [time T01–T16](time-state-test-design-v1.md).
Native/public scenarios below are planned, not executed evidence or installation authority.

After complete applicable admission, use synthetic isolated native PostgreSQL
fixtures and exact reviewed driver/DDL/roles/catalog; record effective flush
settings, source/package/toolchain provenance, actual ordered case inventories,
peer/descriptor custody, budgets and confirmed teardown, including retained resources until blocking workers exit. Core owns private SQL,
commit/file/custody fault evidence; Conformance independently checks public
results/rejected state without importing Core internals or receiving raw audit.
Preserve failed/skipped attempts separately; no AWS or AMD64 performance setup.

| Case | Observable acceptance and requirement links |
| --- | --- |
| A01 — canonical bytes | Actual runtime codec matches every golden byte/size/hash; strict field order/types, decimal bounds, LF and service/action/phase/code relationships; reject duplicates, escapes, extra/omitted data and invalid context. M2-AUDIT-001/UPGRADE-002 |
| A02 — provenance/redaction | Verified immutable user/role bindings only; no key/token/signature/policy/session-name/error-message/SQL-argument canary in DB, export or diagnostics. Retired verified IDs may identify rejection; abandoned private IDs never escape. Inspect all field origins, not regex alone. M2-AUDIT-001/OPS-002 |
| A03 — catalog/roles | Inspect both exact tables/constraints/FKs/indexes/owners/ACLs and canonical aervium_runtime peer mapping; reject missing/unknown objects, records or state without repair. Runtime cannot rewrite/delete events, initialize state or escalate; bookkeeping executor has no audit access. M2-UPGRADE-002/STATE-001 |
| A04 — sequence/counters | Round-trip 0/1/2^63−1/2^63/2^64−1 eight-byte state (event zero forbidden); checked exhaustion, duplicate event/sequence rejection, no gaps among committed rows, exact pending count/bytes including LF. SQL-valid noncanonical/index-disagreeing rows fail application admission. M2-AUDIT-001/002 |
| A05 — atomic mutation pair | Pause before/after state, attempt/result insert and counter update; definite rollback leaves neither identity change nor events/counter advance. Confirmed commit yields state plus adjacent pair with one request and distinct stable event IDs. Inspect effective flush settings. M2-AUDIT-001/CRASH-001 |
| A06 — read/rejection | Authorized reads/GetCallerIdentity and admitted denials commit one result under the same reload gate; no rejection identity mutation or candidate ID. Pre-admission/cap refusal has fixed private diagnostics without claiming DB audit. Race revocation/policy changes and verify serialized decisions. M2-AUTH-001/002/003/AUDIT-001 |
| A07 — unknown state commit | Sever acknowledgement for key/session mutation; no plaintext/success/retry/false rollback, preserve cleanup/shutdown classification. Fresh public metadata/revocation reconciles possible orphan; later query cannot authorize original secret delivery. M2-CRASH-002 |
| A08 — reservation/caps | Count-cap boundary and conservative one/two-record refusal; exact committed bytes versus provisional worst-case slack, checked sum/subtract and synthetic 16-MiB arithmetic boundaries. Do not pad v1 events or claim unreachable native byte-cap states. M2-AUDIT-002/AUTH-003 |
| A09 — bounded batch/order | ≤64 events / 131,072 bytes, indexed contiguous committed prefix, no uncommitted row/gap/SKIP LOCKED; bounded allocations/pages and confirmed read cleanup before file I/O. Exactly four connections including utilities/guard/reconciliation; no account lock through Sync. M2-AUDIT-002/BUDGET-001 |
| A10 — descriptor custody | Real export parent/file UID/mode/ACL/ancestor/symlink/substitution faults before create/write/Sync/checkpoint; reject with held-source cleanup. Exclusive new 0600 file, 0700 parent; no append/truncate/overwrite or new authority from readback. M2-OPS-001/002/AUDIT-002 |
| A11 — partial/write faults | Short/failed/panicking/cancelled write at each boundary; incomplete named range/final LF is never complete batch, no checkpoint, fresh exclusive retry, preserved private orphan classification. Confirm source rows survive. M2-AUDIT-002/CRASH-001 |
| A12 — synchronization order | Inject file and parent Sync failures; checkpoint never precedes both positive confirmations. Controlled process/database crash preserves admitted state; distinguish process-crash from power-loss/filesystem durability evidence. M2-AUDIT-002/CRASH-001 |
| A13 — checkpoint suffix | Append while exporter is outside account lock; exact prefix subtraction preserves new last sequence/suffix counters. Mismatched checkpoint/IDs/bytes or underflow fails closed without skip/repair. Full backlog drains without recursive audit; public actions still audited. M2-AUDIT-002/AUTH-002 |
| A14 — duplicate/unknown checkpoint | Crash/sever ack after file Sync and before/after checkpoint; fresh admission chooses actual DB prefix, duplicates retain exact bytes/IDs/sequence. Dedup by context/event ID, reject conflicting duplicates, never dedup attempt/result by request alone; no automatic old-operation replay. M2-AUDIT-002/CRASH-002 |
| A15 — restart/restore/retention | Preserve events/history/counters across restart; incompatible/missing/corrupt state rejected. Authenticated restore/migration preserves sequence and separately establishes destination-copy provenance; no automatic rewind/reset/prune or old-authority resurrection. Explicit retention/re-export/operator formats still require review. M2-STATE-001/RESTORE-002/UPGRADE-001/002 |
| A16 — outage/resources/public | At capped pending/history fixtures measure exact disk/RSS/pages, deadline/cleanup and capacity recovery; exporter/private status works at cap while audited API admission fails closed. Verify independent public success/rejected-state results on exact candidate. Unbounded lifetime retention is an open policy/budget gate, not satisfied by pending cap. M2-OPS-001/BUDGET-001/AUDIT-002 |

## Synthetic proposal byte check

[audit-record-vectors-v1.json](audit-record-vectors-v1.json) contains six entirely
synthetic complete lines: authorized read, mutation attempt/result, denied result,
maximum scalar metadata and offline operator result. The maximum-scalar fixture
is independent; the six fixtures are not one contiguous database history. No live account capture,
credential, request payload or private audit is included. Metadata names are fixed
allowlisted constants; all IDs/account/time values are invented fixture values.

A standalone Python standard-library proposal check (not runtime implementation)
generates ordered `json.dumps(..., separators=(",", ":"), ensure_ascii=True)` plus
LF after validating the exact table grammar, then checks ASCII bytes, sizes,
SHA-256, strict parse/re-encode equality, and eight-byte unsigned boundary order.
The vector artifact embeds the complete recipe and its hash for reproducibility.
It also records named negative grammar cases and a field-by-field nonsecret
canary rejection check. The largest legal field combination is derived by choosing
the longest action/error/ID and scalar spellings, without padding; its length and
actual pending-byte bound are recorded. Arithmetic cap checks are synthetic and
explicitly distinct from native valid-row cap reachability.

The 2026-10-12 portable proposal run on macOS 27.0 / Python 3.14.7 passed
all six byte/length/hash round trips, 43 named invalid-input cases, all 17
field canary rejections, pair metadata, five unsigned boundary round trips/order
and synthetic cap arithmetic. Extracting the embedded recipe reproduced the
entire vector artifact byte-for-byte; its embedded SHA-256 also verified. Actual
mutation-pair bytes are 906 versus 4,096 provisionally reserved. The longest legal
v1 record is 538 bytes, giving at most 5,380,000 event bytes at 10,000 records,
below 16,777,216. This is a proposal grammar bound, not measured native storage.

This check does not parse/install SQL, test the Go codec/pgx, establish server
field provenance, run native/public A01–A16, prove commit/flush/ownership behavior
or qualify #112/#115. Runtime implementation needs relevant focused codec/fault
checks and later one exact-candidate native/public checkpoint; no full product
suite is required for these documents. Repository foundation/lint/tooling/secrets
checks remain required. All wider schema/custody/operator/resource/release gates
remain open, with historical failed/skipped evidence unchanged.
