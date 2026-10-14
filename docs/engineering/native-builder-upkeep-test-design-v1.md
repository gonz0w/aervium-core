# Disposable catalog builder upkeep — Test Design v1

Status: **Admitted planned matrix** through [Core #244](https://github.com/gonz0w/aervium-core/pull/244),
merge `bc9a62bfaacc438050edfbad96b8d1d8029852ab`. Portable/native case results
remain separately bound in the [preparation evidence](../testing/M2-catalog-builder-preparation.md).
Authority: [BU01–BU10](native-builder-upkeep-v1.md),
[source review/receipt](../testing/native-builder-source-review-2026-10-13.md),
[Core #76](https://github.com/gonz0w/aervium-core/issues/76).
This design refines qualification tooling; it does not replace M2 TDD, FC/PO/BK,
full native product, release, browser, AWS or measured performance gates.

## Independent oracles and execution

Use immutable synthetic inventories and independent package-manager outputs for
portable parser/plan tests. Native tests require a fresh owned local QEMU snapshot,
actual kernel/pkg/filesystem outputs and host supervisor observations. The host
parser must not generate both expected and observed inventory. Failed audit and
partial mutation outputs remain fixtures with failure expectations, never renamed
as passing inventories. Run focused tests while implementing; retain existing
conservative required CI and run the native matrix once the source/profile is
admitted. No general full product or paid hosted suite is required by this design.

| Case | Observable acceptance and faults | Requirement / evidence |
| --- | --- | --- |
| BU-T01 — immutable inputs | Correct hashes admit preparation only. Wrong byte/hash, symlink, changed archive or writable/substituted baseline rejects before boot. Original baseline hashes still match after every attempt. | BU01; portable plus actual host filesystem/native teardown |
| BU-T02 — environment/transport | Exact local-only launch, no shares/agent/cloud/PG/loader override; actual key rotation succeeds. Wrong guest identity, failed rotation, foreign connection or injected variable rejects before inspection/mutation. | BU01/02; host child environment and actual SSH/guest observations, redacted |
| BU-T03 — complete inventory | Independently known base/pkg/ports/dependency sets round-trip; duplicate name, conflicting version/origin, missing edge/package, oversized/truncated output or failed command rejects. All installed entries count exactly once. | BU03; portable hostile vectors and actual native comparison |
| BU-T04 — historical findings | Real fresh audit distinguishes findings from fetch/parser/transport failure. Both are terminal for handoff and preserve raw report/status/hash; an audit naming no runtime package still fails if another installed package is named. | BU03/07; portable errors plus native full audit |
| BU-T05 — protected closure | Exact accepted archives/options/ICU and libedit graph retained. Wrong archive/version/configure flags, unexpected port/shared library/unowned runtime file or broken dependencies rejects. No default stock PostgreSQL or source rebuild fallback. | BU04; portable receipt/source comparison and native package/file/library checks |
| BU-T06 — removal expansion | Independent reverse-dependency graph and actual dry-run removal set agree. Protected dependent, new install/upgrade, implicit addition/removal or changed inventory rejects before mutation. Python/Expat is removed only with its entire allowed unused dependent set. | BU05; portable plans and native dry-run/after comparison |
| BU-T07 — unresolved Expat | Expat required by protected closure causes a terminal review blocker; restoring or renaming the audit output never makes it a fixed artifact. No force, autoremove, signature override or direct file hiding. | BU04/05/07; portable refusal and native dependency observation |
| BU-T08 — authenticated base/reboot | Exact authenticated base transaction and observed reboot accepted. Interrupted patch, wrong fingerprint, unavailable download, unchanged boot identity or mismatched kernel/userland/ABI rejects. Python/Git install path never invoked. | BU06; native package/archive/reboot evidence |
| BU-T09 — final guest minimum | Final graph matches approved plan/base transaction; actual file/dependency checks pass. Remaining Python/pip, unowned interpreter/symlink/extension, extra port, changed retained archive/file or unavailable audit database rejects. | BU07; portable after inventories and actual guest filesystem/pkg observations |
| BU-T10 — zero-finding limit | Actual final full audit has zero findings, recorded current VuXML hash/time/status. Stale, wrong-candidate, absent/truncated or success-text-only evidence cannot hand off. Keep before findings and dated package-only scope. | BU03/07/10; independent native audit and host validation |
| BU-T11 — handoff custody | Exact candidate/live VM/inventory receipt admits preparation only; foreign VM, changed package/source/host/helper/ABI or missing executable-profile review refuses helper/database launch. Two installations cannot share one receipt. | BU08; portable authority substitution plus actual native held custody |
| BU-T12 — partial failure/timeout | Fail each boot/rotation/inventory/plan/mutation/patch/reboot/handoff stage. Supervisor tears down independently; blocked Wait/pipe/callback retains resources, prevents publication and consumes attempt. No late-success revival or resumed partial transaction. | BU09; deterministic host barriers and native fault matrix |
| BU-T13 — final joins and recovery | Confirm owned QEMU/SSH/process/FD/socket/key joins and unchanged baseline. Unknown teardown cannot publish success or start another attempt until custody resolved. Recovery uses a fresh snapshot; historical failed attempts remain. | BU09/10; actual host/guest teardown and clean retry evidence |
| BU-T14 — redaction and scope | Credential/path/canary values absent from sanitized receipt/logs. Private raw logs are retained; native-null proposal cannot become a runtime/catalog/public/CLI/release result. Hosted helper post-launch digest does not pass a pre-execution oracle. | BU02/08/10; portable canaries and native/public receipt inspection |

## Completion rule

Report portable and native results separately with exact signed source, interpreter,
QEMU, image, package/archive, ABI, VuXML, log and teardown hashes. Record every
failed/skipped case and reason. A merged design or portable test suite alone
does not complete BU-T01–BU-T14. Native executable/profile admission and complete
FC01–FC14/PO01–PO12/BK01–BK10/RS/C/M remain open. Core #76 also retains full guest
Python, hosted action, CLI and vendor provenance boundaries outside this profile.
