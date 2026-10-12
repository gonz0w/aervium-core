# M2 protected-role collection slice — focused Test Design v1

Status: Admitted design through Core PR #222, 2026-10-12. Full RS01–RS09
cases remain planned; [isolated portable query evidence](../../testing/M2-catalog-role-components.md)
adds selected mapper/context/cleanup subsets without native qualification.
Review: [Core #221](https://github.com/gonz0w/aervium-core/issues/221) under #110.
Authority: [slice contract](catalog-role-slice-v1.md),
[admitted projection Test Design](catalog-projection-test-design-v1.md),
[schema M01–M16](schema-manifest-test-design-v1.md) and approved [TDD](TDD.md).
The existing byte-codec and SQL/ACL receipts retain their original scope/results.

## Qualification candidate and receipt

Before native execution, admit the implementation's fixed query bytes, strict
semantic mapper, exact transport/field/row/artifact and codec limits. Review builder
upkeep and existing advisory findings before reusing the disposable fixture. Bind
signed source/query/tool/package hashes and authenticated OS/patch provenance.
Use the unchanged reviewed SQL in two fresh PostgreSQL 18.6 installations; alter
unscoped OID allocation history before the second installation and prove protected
role OIDs actually differ. Collect as each actual runtime/migrator peer, one
connection at a time. Compare all expected role fields independently against
source/native defaults, rather than treating identical omissions as acceptance.

Scan redacted failures and public receipts with synthetic unexpected-role-name,
setting-value and password canaries. SQL must never select password material or
setting values; keep raw linkage/OIDs private, without credentials or data rows.
Record every named case's actual pass/fail/skip and source, preserving failed
attempts. Privileged fault setup belongs only in disposable fixtures, never the
ordinary collector. Roll back each safe metadata fault and confirm baseline
restoration before continuing. Uncertain rollback/cleanup requires terminal
failure and a fresh fixture; never silently continue after it.

| Case | Required observable result / mapping |
| --- | --- |
| RS01 — clean installations | Independently reconcile all four role fields, null defaults and zero denial inventories on both installations and both real peer logins; different actual role OIDs yield identical partial artifact bytes/digest. This is only a role slice of C01/C11/C14, not a complete catalog baseline. |
| RS02 — exact role set | Missing role, rename outside reserved prefix, extra reserved role, equal-count substituted role and duplicate synthetic record reject. Query order permutations retain all records and canonical key order. Verify R01's fifth row rejects even if four expected names were already seen. C03/C04/C12. |
| RS03 — every role attribute | Independently toggle each privilege/inherit/login flag on each role, change connection limit, add finite/infinite expiry or explicit empty/nonempty global role config. No changed field is omitted or normalized to baseline. Raw expiry/config values are never needed for rejection. C10/C11. |
| RS04 — membership directions/options | Add external-to-protected and protected-to-external membership, protected-role pairs, predefined escalation and a multi-hop path touching a protected role. Fault admin/inherit/SET options independently, including all false; every edge rejects regardless of option values. Synthetic unresolved endpoint/grantor must not turn a forbidden row into absence. C10/C12. |
| RS05 — setting scopes | Add global protected-role, protected-role/target, protected-role/other-database, target/all-roles and target/other-role settings. Synthetic zero/zero, null/empty arrays and large canary arrays reject as rows without exposing values; an unrelated other-role/other-database row is outside scope. Missing/extra target resolution rejects before an empty setting result. C10/C11/C12/C14. |
| RS06 — context and visibility | Wrong peer/current_user/session_user, admin SET ROLE, database/socket, version/provenance, permission denial, missing field, SQL error and incomplete row delivery reject. Use actual connections; no pg_authid grant, broad role or SECURITY DEFINER workaround. Matching readable fields never prove NULL passwords or HBA/ident custody. C02/C11/C14. |
| RS07 — semantic and byte boundaries | Unknown/missing/duplicate root/role fields, wrong types, nonminimal integers, non-ASCII/unknown names and partial/malformed bytes reject. Check exact inclusive/one-over limits for transport, each field/row/artifact and codec budgets, as well as expected+1/missing/substituted rows. Independent encoder and exact LF/digest agree. No partial success on any failed probe. C03/C12. |
| RS08 — time/resource/cleanup | Fault query/transport timeout and cancellation at every stage, delayed/unconfirmed worker/connection exit and cleanup error. Total deadline is not reset per query; connection/ownership remains held until confirmed cleanup and uncertainty stays terminal. Measure actual client/server RSS, wall time and connection use with hostile unrelated catalog growth; LIMIT alone earns no resource pass. C12/C14; product C13 remains separate. |
| RS09 — authority and redaction | Wrong source/query/profile/SQL/provenance binding, observed expected hash and use of partial artifact as full startup descriptor reject. No password/setting/name canary, raw SQL/server error or private OID appears in public output. Confirm guest/socket/process/temporary-key teardown and unchanged protected fixture/inventory sources. C02/C14. |

## Remaining acceptance

This PR runs documentation foundation/link/lint/tooling/secrets checks and verifies
source preservation. It does not implement/execute the queries, qualify defaults,
password absence, native visibility/resource/byte bounds or full C01–C14.
After admission, implement and qualify only this slice; other mandatory families
retain separate reviewed query/profile work. Product DDL/shared-role races and
same-name replacement/pre-use continuity require #112 integration. Neither this
design nor a later passing partial artifact closes #108/#109/#111/#112/#119 or
the broader #110/#105 acceptance gates. AWS/performance deferrals remain intact.
