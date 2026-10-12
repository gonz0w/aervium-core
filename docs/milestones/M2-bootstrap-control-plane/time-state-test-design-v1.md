# M2 durable time v1 — planned Test Design

Status: Proposed with [time-state v1](time-state-contract-v1.md) and
[ADR-0005](../../adr/0005-m2-durable-time-admission.md), under
[Core #201](https://github.com/gonz0w/aervium-core/issues/201), parent
[schema gate #110](https://github.com/gonz0w/aervium-core/issues/110).
All cases are planned refinements of the approved [Test Design](TDD.md), not
executed evidence or completed global requirements.

Use synthetic non-secret identities/times and a dedicated disposable patched
FreeBSD PostgreSQL fixture with reviewed physical schema/grants and exact admitted
sources/driver/packages. Control wall and monotonic samples independently at named
barriers; do not change a personal host's clock, database or services. Native
source/build/runtime correspondence, effective flush settings, named inventory,
private artifact/listener/process/VM cleanup and untouched baseline belong in the
candidate receipt. Conformance owns independent public assertions without Core imports.

| Case | Observable acceptance |
| --- | --- |
| T01 — exact representation | Epoch, last permitted pair, nanosecond/cross-second order and >2262 instants round-trip exactly; null/negative/overflow/nanosecond normalization/missing/duplicate/context/version cases reject without repair |
| T02 — checked duration | Existing default/request/role limits remain; valid addition preserves nanoseconds; range/overflow/nonpositive expiry rejects; no rounding to display precision or new duration on restart |
| T03 — restart floor | Below/equal/above committed floor at startup reject/admit as specified before listener/certificate use; original session issue/expiry and trust survive normal restart |
| T04 — live regression | Inject backward wall movement below local and durable floors, including below local while above older durable floor; monotonic time/deadline still advances. No clamping/cached authority, result or repair after correction |
| T05 — forward/equality/expiry | Equal time is valid; forward confirmed floor expires session at exact expiry and afterward. Subsequent backward correction fails; repeated session names retain independently issued expiries |
| T06 — actual lock/order | Account FOR UPDATE held while separate pre-existing time row advances; inspect actual trigger/FK/function locks. Controlled competing advances never lower the row; unexpected returned identity/pair rejects. No account/catalog/counter mutation or hidden lock cycle; contention fixture is not multi-writer support |
| T07 — independent bookkeeping | Confirm floor then force authorization rejection, audit-cap/insertion failure, outer rollback and Seal failure. Floor persists, identity mutation does not, no false successful mutation audit; committed reservations retain their own cap |
| T08 — definite abort | Abort before time COMMIT begins; old floor persists, no authority/result, no public request replay |
| T09 — uncertain floor commit | Independently demonstrate committed and aborted server outcomes after lost client acknowledgement; neither grants old operation permission. Cleanup confirmed or shutdown/ownership retained; later read cannot repair the gate |
| T10 — crash barriers | Kill writer/DB before/after confirmed time barriers and outer COMMIT; recover actual floor/identity/audit combinations, preserve original expiry; retain uncommitted-observation detection limits |
| T11 — late expiry/cancellation | Advance/cancel at pre-Seal, pre-outer-COMMIT and post-commit delivery barriers; no Seal/success/secret after the applicable gate fails. A pre-Seal failure burns capacity. Detached times/copied abandoned gates grant no permission. Distinguish rollback from committed-undelivered allocation and prove explicit metadata/revocation cleanup |
| T12 — public/authentication | Independent durable SDK/GetCallerIdentity/signing/session requests revalidate token/generation/role/policy/expiry at the locked boundary; source-key deactivation and role deletion preserve existing semantics; ingress time is provisional |
| T13 — TLS/certificate integration | Stored CA/leaf/key/name/version checks use admitted UTC at startup and subsequent relevant use; expired/mismatched material fails, no per-restart CA replacement or invented renewal lifetime |
| T14 — rotation/migration/restore | Preserve exact pairs/expiry through compatible rotation/migration; wrong manifests/casts reject. Authenticated backup retains floor; isolated restore cannot lower it and resets all old authority before use, without post-snapshot anti-rollback claim |
| T15 — privileges/resources | Actual runtime reset/delete/recreate/arbitrary UPDATE/DDL denied; approved bounded advance only. Guard + outer + sequential time/reservation + export/reconciliation/external utilities never exceed four; deadlines and cleanup use existing budgets |
| T16 — redaction/evidence | Fixed failure categories/output and DB/log/private artifact scans exclude secrets/raw SQL/arguments; no unjoined workers/readers/listeners. Record every actual pass/failure/skip and exact candidate inventory, not planned rows as passes |

T01/T03–T11 refine M2-TIME-001 and M2-STATE-002; T02/T05/T11/T12 refine
M2-AUTH-001/003; T13 refines M2-PAYLOAD-002; T07–T11 refine M2-CRASH-001/002
and M2-AUDIT-001; T14 refines M2-RESTORE-002 and M2-UPGRADE-002;
T06/T09/T15/T16 refine M2-OPS-001/002. These links do not close broader gates.

Use deterministic sample/DB/driver/process barriers and independent committed
state inspection, not sleeps or a later successful timestamp read. Portable
pair/order/duration components can be reviewed after this design's admission;
they establish no confirmed database time authority or listener/session admission.
Run focused relevant checks during implementation; batch full native/public/operator
qualification at the first-slice checkpoint. This design-only PR runs foundation,
links, lint, tooling regressions and secret checks, with no native/clock/database
execution claim. AWS and dedicated AMD64 performance remain deferred.
