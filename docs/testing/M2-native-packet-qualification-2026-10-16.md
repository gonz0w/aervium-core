# M2 root packet primitive qualification — October 16

**All six admitted packet cases pass**, including the corrected pair-owned and
final global cleanup checks. The exact native output, zero exit/empty stderr,
fresh same-lease preparation and independent outer teardown/input checks all
satisfy the terminal predicate. Scope is one root single-process FreeBSD/amd64
correctness experiment; this does not qualify installed collectors or M2 runtime.

Core [#281](https://github.com/gonz0w/aervium-core/issues/281), parent #110.
Requirements M2-STATE-002, M2-UPGRADE-002, M2-OPS-002, M2-BUDGET-001; admitted
[exact plan](../milestones/M2-bootstrap-control-plane/native-packet-measurement-plan-v1.md),
[packet profile](../milestones/M2-bootstrap-control-plane/catalog-native-packet-profile-v1.md)
and [LC stages](../milestones/M2-bootstrap-control-plane/catalog-installed-fixture-custody-v1.md).
The [sanitized receipt](M2-native-packet-qualification-2026-10-16.json) retains
candidate identities, actual output, audit facts, independent predicates and
private receipt hash. GitHub owns live task status and dependencies.

## Exact candidate and execution boundary

Maintainer-merged [Core PR #280](https://github.com/gonz0w/aervium-core/pull/280)
has canonical commit `423ac42a986dd7fa4d2a366e28d6fbe5d63e8667`, tree equal to
retained signed reviewed head `b49e21dcad0af955a8ed13ce645fe53f1b0ec3e4`.
GitHub canonical signature verification and local SSH review-head verification
pass. Signed implementation source `0a097f2082a0ca24bca9014531a3c854814adfaa`
remains an ancestor of that retained execution head. Actual signed Git archive,
all 80 selected inputs, fixed pin, two reproduced full manifests/binaries, host
interpreter/signers, four runtime archives and readonly baseline/assets were
authenticated before entry. Source/pin/binary/HEAD stayed unchanged through final
independent checks; only then was this documentation branch created from main.

The executed artifact is **7,929,716 bytes**, SHA-256
`3cf0d3544b04ca723960f52df92f606e3a6cb150b101c55f2269caba0b213b45`.
No new build, changed-source fallback, extra guest probe or second attempt occurred.
The fixed pin's `native_executed: false` remains its historical build-only record;
this separate dated observation supplies execution evidence without changing that
bound source/profile/plan/pin. Canonical squash ancestry alone is not substituted
for signed source/archive/ancestry validation.

## Fresh preparation and actual native result

One disposable QEMU TCG snapshot used four vCPUs/4096 MiB, loopback SSH and no
host shares/VNC. The temporary transport key rotated before inventory/mutation.
Initial package-file integrity and fresh audit completed; three Python/Expat
findings in two packages remain retained. Checked dry run/reinventory/removal
deleted 18 unused packages. Authenticated pkgbase update/reboot reached matching
kernel/running/userland **15.1-RELEASE-p5**, ABI **FreeBSD:15:amd64**.

Exact runtime archive readbacks/manifests/dependencies, package-file integrity,
executable/library hashes, repository trust and interpreter-residue checks passed.
The fresh final audit at **2026-10-16T03:25:07Z** reported **zero findings across
504 packages**. Both advisory fetches and initial findings remain recorded; the
broader #76 tooling/advisory disposition stays open. This terminated lease cannot
be reused as preparation authority for a later installation or experiment.

The binary was uploaded once with fixed namespace/noclobber/mode/hash readback
and invoked through the exact reviewed root/env/argv/Dir launcher. Root IDs,
complete saved/effective/real UID/GID/group/untainted profile, exact unordered
three-variable environment and p5 kernel guards passed. Native output was exactly:

```text
{"cases":["ABI","LIMITS","TRUNCATION","EMPTY_EOF","RIGHTS","CANCEL"],"kind":"packet_primitives","version":1}
PASS
```

Native exit **0**, empty stderr, stdout SHA-256
`63801410f27313243323ea611b2c9f667c6cd4b72495f3567ab252cd588c634e`.
The controller records all six cases, `local_measurement_pass: true`, complete
preparation and aggregate `passed: true` only after its outer joins/checks.
Independent positive-publication checks also all pass.

| Case | Observed passing scope and limit |
| --- | --- |
| ABI | Actual original sockets CLOEXEC/nonblocking with persistent credentials; repeated records each direction, EOR and independent native one-group root cmsg oracle. No cross-process or installed-entry claim. |
| LIMITS | Eight 1024-byte records each direction, terminal ninth send. Selected packet/count/8192-byte bounds only. |
| TRUNCATION | 1026-byte raw send yields 1025-byte prefix/control/normalized flags 0, then retained final byte/control 0/EOR. Complete 1025-byte and missing-EOR inputs reject distinctly from EOF; failed endpoint remains failed. No endpoint reassembly. |
| EMPTY_EOF | Zero payload with credentials/normalized flags 0 passes raw oracle; write-half shutdown yields zero payload/control/flags. Endpoint rejects the control-only message distinctly from EOF and stays failed. |
| RIGHTS | Three received pipe canaries are kernel-CLOEXEC before explicit marking, closed once and immediately observed EBADF; payload rejects. No arbitrary flood or concurrent-exec leak claim. |
| CANCEL | Actual receive method entry/return, original cancellation and known descriptor/watch joins. No particular sleeping-kernel-instruction claim. |

Every pair's known originals/duplicates pass EBADF closure probes and its own
registry-absence check. The case cleanup registered before acquisition runs last
and finds the complete native pair registry empty. Original <=two-pair cap and
five-second pair, 20-second test, 30-second host command and BU bounds remain.
No nil-close/elapsed-time shortcut replaces actual joins or retained uncertainty.

## Independent outer custody and retained history

All **71 command I/O records** and **72 owned child waits** joined. Independent
checks confirm actual VM/SSH/reader/writer/timer/Wait completion, not aborted,
removed temporary keys/config and connection refusal at only this attempt's owned
loopback SSH port. Reviewed HEAD remained clean and retained, its tree still
matched canonical main, and host runtime/signer/source/archive/pin/binary/QEMU/
readonly baseline inputs stayed unchanged. Attempt storage contains numbered
streams and final receipt only; no live or reusable lease remains.

Private terminal receipt SHA-256
`6e92cf32c81afe2000e0fda741cb4b7f5c070caf4b66acd84005ccc225757b21`
is retained. Private raw inventories, PIDs, descriptor values, transport endpoints
and keys are excluded from Git. The source of expected identity remains kernel
capture; no decoded payload or caller digest supplies admission authority.

Earlier [entry refusal](M2-native-packet-entry-admission.md),
[root refusal](M2-native-packet-root-admission.md),
[record-semantics failures](M2-native-packet-record-semantics.md),
[SSH preparation refusal](M2-native-packet-preparation-observation-2026-10-16.md)
and [cleanup-scope failures](M2-native-packet-cleanup-scope.md) keep their own exact
candidates, failed/skipped portions and receipts. This pass does not retroactively
qualify those attempts or replace their original findings.

## Next admission boundary and remaining acceptance

The root primitive prerequisite now has actual bounded evidence. The next
implementation batch remains the admitted installed tools, concrete source/kernel/
target and entry/FD custody plus host supervision composition under LC. Its exact
signed source/module/license/build/binary candidate, current advisory/profile and
bounded measurement plan require review before new guest execution. The frozen
worker and API-first/product boundaries remain unchanged.

This pass supplies no ordinary non-root/saved-ID/taint/group15/16, cross-process/
fork/launching-parent/reap/death, inherited FD3/CLOEXEC-before-worker/concurrent-exec,
restricted SSH/installed controller/Owner/observer entry, PostgreSQL/source/library/
target/SQL/observer OS-absence or full host qualification. In particular, the
measurement chroot lookup chain does not prove LC03 private-account-file absence
or LC04 restricted installed entry. The preparation SSH policy is not collection
SSH admission.

Two fresh installations/different actual role OIDs and full LC/FC/PO/BK/RS/C/M/
resource/catalog/schema/runtime/operator/public/browser/release acceptance remain
open under #110/#106/#105/#104. AWS comparison and dedicated AMD64 performance
remain deferred; TCG correctness supplies no physical performance evidence. This
receipt adds no product behavior, dependency, workflow, paid automation, installed
service, deployment or live-system change.
