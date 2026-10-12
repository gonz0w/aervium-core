# M2 initial schema manifest — planned native Test Design

Status: Proposed, 2026-10-12, with [the candidate](schema-manifest-v1.md).
Review: [Core #213](https://github.com/gonz0w/aervium-core/issues/213),
under [Core #110](https://github.com/gonz0w/aervium-core/issues/110).
Authority: approved [TDD](TDD.md), admitted B/I/A/E/R/T designs and candidate
[source inventory](schema-source-inventory-v1.json). All M01–M16 cases below
are planned. Lexical source inventory reproduction is not SQL/catalog execution.

After applicable admission, use disposable isolated native FreeBSD PostgreSQL
18.6 with exact reviewed SQL, driver, binary, packages/options, peer configuration
and OS patch provenance. Core owns private catalog/role/installer/fault evidence;
Conformance separately qualifies public behavior without database/Core internals.
Record named cases, source/catalog/inventory hashes, actual settings, four-connection
accounting, per-case results and confirmed teardown. Keep failed/skipped attempts;
never capture passwords, private keys, credentials, customer rows or raw server
errors. AWS and measured AMD64 remain deferred; no live cluster is used here.

| Case | Observable acceptance / requirement links |
| --- | --- |
| M01 — exact inventory | Reproduce 18 tables/5 schemas/2 functions/2 explicit indexes from reviewed source. Independently enumerate native PK/UQ/RI/TOAST objects and constraints; descriptor agrees with exact installed catalog. M2-STATE-002/UPGRADE-002 |
| M02 — source versus native | Native symbolic descriptor excludes OIDs/physical identifiers/data/statistics but includes semantics; two clean installs agree. Changed DDL/ACL despite unchanged version/digest rejects. Null baseline cannot authorize start. M2-UPGRADE-002 |
| M03 — actual creators | Install under storage owner/executor SET LOCAL ROLE; verify actual current creator, final ownership, defaults and removal of temporary CREATE before commit. No visible PUBLIC-executable window. M2-BOOT-001/002 |
| M04 — global defaults | Poison actual-creator global PUBLIC EXECUTE or extra per-schema/login grants. Installation rejects unexpected roles/defaults; global revocation removes actual PUBLIC defaults. Final-owner-only/per-schema-only revocation is not accepted as proof. M2-UPGRADE-002/OPS-002 |
| M05 — runtime positive grants | Execute every admitted runtime SELECT/INSERT/DELETE/column UPDATE and both narrow function signatures as actual peer login. FOR UPDATE works through singleton privilege. No direct counter/watermark UPDATE. M2-STATE-001/KEY-003/TIME-001 |
| M06 — runtime negative grants | As runtime reject DDL/TEMP/TRUNCATE/history deletion or mutation/account initialization/secret or active-key/pointer UPDATE/grant options/role escalation, plus unexpected function overload. Rejected probes retain state and audit semantics. M2-STATE-002/UPGRADE-002 |
| M07 — executor authority | Functions can update only their intended rows/columns; executor cannot create, access identity/audit/endpoint/manifest, write anchor/catalog or become storage owner. Exact body/config/security/result/parallel/strict flags match. M2-KEY-003/TIME-001 |
| M08 — offline boundary | Actual migrator exercises exact matrix; cannot rewrite immutable history/time/attempts/manifest or SET ROLE. Enforce initial-value/phase invariants in operator, not merely INSERT ACL. Writer/exclusive lock conflict prevents offline action; ordinary DML cannot run a schema transition. M2-BOOT-001/ROTATE-001/RESTORE-002 |
| M09 — peer/database rights | Confirm exact OS-user/role/database/socket mapping, no password/TCP/environment fallback, PUBLIC CONNECT/CREATE/TEMP/public-schema rights, no inbound/outbound indirect membership or predefined escalation. M2-OPS-001/002 |
| M10 — manifest tuple | Missing/extra singleton, zero/unknown/mixed/newer tuple, wrong/short digest or per-row mismatch rejects before private use/listener. Valid marker cannot override missing anchor/unprovisioned or corrupt state. M2-UPGRADE-002/BOOT-001 |
| M11 — constraints/indexes | Individually fault valid/enforced/deferrable/action/key/opclass/collation/index-ready/predicate flags, stock RI trigger linkage/enablement and uniqueness; extra/dropped/default/generated columns, RLS, rule/view/overload reject. M2-STATE-002/UPGRADE-002 |
| M12 — privilege drift | Same-named owner/function replacement, column grant option, null/default ACL fallback and each membership option fail exact/effective comparisons. Preserve required invisibility errors as rejection, not broad helper/administrator grant. M2-UPGRADE-002/OPS-002 |
| M13 — bounded catalog read | Missing/duplicate/extra and oversized projection results reject; expected+1 overflow is observed, not truncated. Exercise coherent snapshot/DDL races and bounded waits; actual aggregate query/cardinality limits come from reviewed baseline. M2-BUDGET-001/OPS-001 |
| M14 — commit/cleanup faults | Fail installation before/after final revokes or sever commit acknowledgement; no auto replay/false rollback/implicit repair. Cancellation retains ownership/connections until confirmed worker exit; uncertain cleanup terminal. No successful bind/profile on partial or unconfirmed installation/provision. M2-BOOT-002/CRASH-002/OPS-001 |
| M15 — preservation/migration | Normal restart unchanged; offline rotation preserves IDs/key meaning and confirmed counters/time, restore follows existing reset/history rules. No schema upgrade yet admitted. Future exact compatible transition retains backup; old/unknown binary refuses rollback before bind. M2-UPGRADE-001/002/STATE-002 |
| M16 — receipt/redaction/resource | Scan synthetic SQL/name/secret canaries through private/public failures and receipts; count all utility connections against four. Record settings/disk/RSS/cleanup on exact native candidate. Source inventory hash alone cannot close native/public/resource gates. M2-OPS-002/BUDGET-001/COMPAT-001 |

Required repository foundation/link/lint/tooling/secrets checks and inventory
reproduction qualify this documentation-only PR. Do not run full native/public
suites merely to review it. Later fixture/component work runs focused catalog/
ACL/version/fault cases, then the appropriate exact-candidate integration gate.
No M01–M16 pass, installed schema, runtime or release readiness is asserted here.
