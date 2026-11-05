# M1 local developer preview readiness — 2026-10-09

Merged Core `5a92996215e3ee5371206a87c87c5547f5bc9cdf` / Conformance
`d6755fb25f7c5937afcae13a2a82acc28c340704` complete the selected Go 1.27.2
[local qualification](https://github.com/gonz0w/bsdcloud-core/blob/96e63fd9b8ccc8493b68d84a12466eb5c511db35/docs/testing/M1-patched-local-qualification-2026-10-09.md). This reconciles all 23 scoped operations and
ten PRD requirement families before personal testing. Evidence review remains
pending; no personal maintainer acceptance is recorded.

| Local checkpoint | Verified result |
| --- | --- |
| FreeBSD and OpenBSD | Per OS: 427/426 current/earlier Core passes, 68,276 SDK passes plus six expected skips, and all 788 operator checks; FreeBSD races pass |
| All eleven fuzz targets | At least 600 mutation seconds each, with source/toolchain/log/corpus verification |
| [Offline CLI/SDK workflows](client-workflows-evidence-2026-10-09.json) | All 63 cases, 28 controls and four real 900-second expirations; exact source/binary/clock/inventory and teardown verified |
| Host developer preview | All 180 SDK/operator/audit cases and strict TLS health/negative controls |
| [Dated artifact review](../engineering/M1-artifact-review-2026-10-09.md) | Locked graph/licenses/builds and zero reachable runtime findings; retained scoped CLI exception |

The [23-operation table](M1-operation-traceability.md), [field catalogue](sdk-field-contract.md),
[session result contract](session-result-contract.md), [input coverage audit](M1-input-coverage-audit-2026-10-05.md)
and [independent raw GET/POST lifecycles](raw-query-transport-contract.md) retain
the detailed per-operation assertions and limits. The frozen 180-case primary
report executes these additional helpers without changing its stable inventory.

| PRD requirement family | Implemented/local evidence |
| --- | --- |
| PRD-M1-001 | Core Query tests; independent raw GET/POST helpers for all 23 operations; SDK envelope/correlation guards |
| PRD-M1-002 | Core signing/authentication cases and vectors; independent SDK and raw negative controls; extended signing fuzz |
| PRD-M1-003 | Core identity/pagination cases; SDK/raw user, access-key and inline-policy lifecycles and input contracts |
| PRD-M1-004 | Core policy grammar/authorization; independent user/role array and deny precedence helpers; extended policy/ARN fuzz |
| PRD-M1-005 | Core role/trust/session cases; SDK/raw role and STS workflows; real 900-second client expirations |
| PRD-M1-006 | Core account/ID binding; 181 independent fixture/cursor isolation cases; complete SDK result relationships |
| PRD-M1-007 | Core bounds/quota/concurrency/failure and nonallocation cases; 77 operator recovery cases; public rejection-state preservation |
| PRD-M1-008 | Core audit failure/redaction/diagnostic cases; 180 SDK/diagnostic/private audit operator suite |
| PRD-M1-009 | 60 reset, 170 unprivileged startup and 120 distinct-revision upgrade/rollback operator cases |
| PRD-M1-010 | exact merged candidate source/binary provenance; both native BSD suites; CLI/SDK workflows; artifact review; traceability report |

The workflow receipt reuses the exact existing client/control inventories and
unmodified private isolated CLI 2.37.7. Both host executables have clean exact
VCS revisions and Go 1.27.2 metadata. Every real session passes clock agreement
and modeled identity/IAM expiry rejection; SDK expiry also requires HTTP 403.
Final public inventory contains only the original bootstrap user/key, with no
roles. Core, forwards, private VM/homes and fixture files are removed, and an
independent host check finds both fixture listeners refused. No deadline,
attempt/output bound, TLS guard or qualification control was relaxed.

Next, review the evidence and follow the [personal local testing guide](maintainer-local-testing.md).
It uses a focused 180-case check and a disposable running instance; it requires
no AWS account or another full/native/fuzz run. Report source revisions and safe
failed case names; keep credentials, bundle contents and raw captures private.

AWS-specific work remains fully deferred until local completion, your personal
testing and an explicit decision to resume. Dedicated native AMD64 performance
is separately deferred. The CLI exception from #94 retains unresolved urllib3
advisories and native/vendored provenance gaps. M1 stays active, with C0 developer
evidence only; M1 closure, released C1/C2 and observed AWS equivalence remain open.
