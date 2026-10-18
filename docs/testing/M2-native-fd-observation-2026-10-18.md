# M2 descriptor and exec attempt — October 18

**SELF_TABLE passes; STDIO_EXEC fails; the four later cases are NOT_RUN.**
The actual child predicate is unknown because the reviewed parent reported only
`stdio actual exec/EOF/Wait/watch`. No successful summary or native qualification
is inferred. All independent outer teardown and unchanged-input checks pass.

Core [#296](https://github.com/gonz0w/aervium-core/issues/296), parent
[#110](https://github.com/gonz0w/aervium-core/issues/110). Requirements
M2-STATE-002, M2-UPGRADE-002, M2-OPS-002, M2-BUDGET-001. The
[sanitized receipt](M2-native-fd-observation-2026-10-18.json) retains the actual
failed outcome, case boundaries, candidate/audit facts and cleanup predicates.
GitHub owns live task status and dependencies.

## Reviewed candidate and one attempt

Maintainer-merged [Core PR #295](https://github.com/gonz0w/aervium-core/pull/295)
has canonical commit `9c375f56a6688c8b7ea6fca12a68cb18dd8500f9`, with a tree
identical to signed reviewed execution head
`be69a9f62957d1bf68a0693cc773382062a016d9`. Canonical GitHub signature and local
review/source SSH signature checks pass. Signed implementation source
`703b95210133b48f58b364713c2d4d8a2a1e2c57` remains an ancestor of that retained
head; canonical squash history does not replace strict ancestry/archive proof.

Actual signed archive bytes, all **113 selected inputs**, the
[original pin](https://github.com/gonz0w/aervium-core/blob/9c375f56a6688c8b7ea6fca12a68cb18dd8500f9/docs/milestones/M2-bootstrap-control-plane/native-fd-measurement-candidate-v1.json),
two reproduced candidate builds, host interpreter/signers, four runtime archives
and readonly baseline/assets were authenticated before entry. The executed
artifact is **9,207,014 bytes**, SHA-256
`d4e1548e3389f0bd8f319f57bef156f661945d21ddd647a57e7574518ed35023`.
The original [plan](https://github.com/gonz0w/aervium-core/blob/9c375f56a6688c8b7ea6fca12a68cb18dd8500f9/docs/milestones/M2-bootstrap-control-plane/native-fd-measurement-plan-v1.md)
and [Test Design](https://github.com/gonz0w/aervium-core/blob/9c375f56a6688c8b7ea6fca12a68cb18dd8500f9/docs/milestones/M2-bootstrap-control-plane/catalog-fd-measurement-test-design-v1.md)
define this attempt, separately from the proposed replacement.

One fresh QEMU TCG snapshot used four vCPUs/4096 MiB, loopback SSH and no
shares/VNC, retaining the same concrete preparation/transport/key lease through
execution and teardown. The key rotated before mutation. Initial audit retained
**three Python/Expat findings in two packages**; the checked removal plan deleted
**18 unused packages**. Authenticated pkgbase update/reboot reached matching
kernel/running/userland **15.1-RELEASE-p5**, ABI **FreeBSD:15:amd64**.

Exact runtime archive readbacks/manifests/dependencies, package-file integrity,
executable/library/repository and interpreter-residue checks passed. The final
fresh audit at **2026-10-18T15:24:53Z** reported **zero findings across 504 packages**.
Both advisory fetches and the initial findings remain retained. These completed
preparation stages do not make the failed composed attempt a passing standalone
preparation or reusable live lease. Broader tooling/advisory gate #76 stays open.

Only the exact candidate was uploaded once with the reviewed noclobber namespace,
mode/hash readback and fixed root/env/argv/Dir invocation. No changed binary,
diagnostic guest probe, fallback or retry occurred. No database was started.

## Actual result and scope

Native command exit **1**, **187 stdout bytes**, empty stderr. Stdout SHA-256:
`d2750403f7517fee10dbdb13fbf52c7d675cd98db2bd352f7e7eda1721b9c658`.
Private numbered record 63 retains the original output. Controller
`fd_measurement` remains null, `prepared` is unset and aggregate `passed` is false.
The canonical six-case success summary is absent.

| Case / Test Design lane | Actual result and limitation |
| --- | --- |
| SELF_TABLE / FD07 | PASS: bounded actual self table recognizes held pipe descriptors against independent Fstat/CLOEXEC checks, closes them and recaptures. The sequential subtest returned true including cleanup. This is no all-process, atomic snapshot or descriptor-ownership authority. |
| STDIO_EXEC / FD08 | FAIL: parent reports `stdio actual exec/EOF/Wait/watch`. Child predicate unknown; entry, poller, pipe/env/EOF, table/layout/flags, output and Wait causes cannot be distinguished from this receipt. No stdio/exec qualification. |
| FD3_ADOPT / FD09 | NOT_RUN: first-failure stop prevented entry. |
| WORKER_NO_LEAK / FD10 | NOT_RUN: first-failure stop prevented entry. |
| CONCURRENT_EXEC / FD11 | NOT_RUN: first-failure stop prevented entry. |
| EXTRA_REJECT / FD12 | NOT_RUN: first-failure stop prevented entry. |

SELF_TABLE's scope follows the exact reviewed sequential `t.Run` control flow,
not a fabricated partial success summary. Its pass does not override STDIO_EXEC
failure. Detached kernel tables omit FD_CLOEXEC and drop/reacquire locks; neither
table equality nor a numeric descriptor grants atomic history or lifetime custody.

## Independent cleanup, history and next review

All **64 command I/O records** and **65 owned child waits** joined. Independent
checks confirm VM/SSH/readers/writers/timers/Wait completion, no abort, removed
temporary keys/config and connection refusal at only this attempt's owned SSH
port. Host runtime/signer authority, source/archive/pin/binary/QEMU, runtime archives,
readonly baseline/compressed assets and clean retained reviewed HEAD matched.
Those checks completed before creating the replacement branch from canonical
main or changing any bound input. The initial sandboxed endpoint probe could not
establish refusal; the authorized network-capable independent probe did, without
launching a new guest or repeating the experiment.

Private terminal receipt SHA-256:
`6067bfbf283a9f4d9a4b40cf4102cb9e75e8461794b4b83499bab93771cfe262`.
Raw tables, descriptor/PID/credential/path inventories, endpoints and keys stay
outside Git. The [earlier source/build receipt](M2-native-fd-measurement-2026-10-18.json)
keeps its historical build-only statement. Earlier
[packet successes and failures](M2-native-packet-qualification-2026-10-16.md)
retain their original candidates, failed/skipped portions and limitations.

The same PR proposes [Core #297's redacted diagnostics and replacement candidate](M2-native-fd-diagnostic-candidate-2026-10-18.md).
It preserves this failed receipt; it does not claim to fix an unknown native
cause. Exact source/archive/pin/two-build review and maintainer merge precede any
replacement execution. No second guest attempt accompanies this change.

Installed controller/Owner/observer/frozen-worker FD/entry/loader/stdio/SSH,
ordinary accounts/saved IDs/taint/groups15/16/fork/parent-death/reap, complete
parent/target authority, PostgreSQL/library/socket/SQL/backend-to-OS/ESRCH,
server descendants, two installations/different OIDs and full LC/FC/PO/BK/RS/C/M/
resource/catalog/schema/runtime/operator/public/browser/release gates stay open
under #110/#106/#105/#104. Measurement chroot is not LC03 private-account-file
absence or LC04 installed entry. AWS comparison and dedicated AMD64 performance
remain deferred. No product dependency, workflow, service, deployment or live
system changes here.
