# M2 native packet primitive candidate review

Under [Core #261](https://github.com/gonz0w/aervium-core/issues/261), schema parent
#110; M2-STATE-002, M2-UPGRADE-002, M2-OPS-002, M2-BUDGET-001. Core #260 merged
`e3e60f897a303c5d3ab12e95e4dce8f8cb71502b`, full required CI 38659298264 PASS;
subscription-dependent dependency review SKIPPED. [Plan](../milestones/M2-bootstrap-control-plane/native-packet-measurement-plan-v1.md),
[fixed candidate](../milestones/M2-bootstrap-control-plane/native-packet-measurement-candidate-v1.json)
and [dated evidence](M2-native-packet-measurement-candidate-2026-10-14.json).

The p4 review below is historical. Its exact pin is retained at
[Core #262's canonical tree](https://github.com/gonz0w/aervium-core/blob/fee5405/docs/milestones/M2-bootstrap-control-plane/native-packet-measurement-candidate-v1.json).
The current fixed pin is the [p5 replacement candidate](M2-native-packet-p5-candidate.md)
under Core #265, requiring its own exact review before execution. Neither has a
native result in this repository.

## Review outcome

Deliver an exact unexecuted binary and six-case experiment, paired with a bounded
same-lease host stage. This PR performs implementation/build/host verification
only. Its maintainer merge admits only that exact primitive measurement scope;
actual observations are a later tracked outcome. Neither signatures, cross-builds,
JSON pins nor a source hypothesis are passing native evidence.

The test-only gate requires the single fixed test name, timeout, separator and
public experiment selector. Ordinary native Go testing skips it. It runs one root
process with anonymous sockets/pipe canaries only: no worker/helper child, database,
network listener, account change or service. ABI uses independent native cmsg
parsing/current kernel identity; bounds, truncation, empty-vs-shutdown, three actual
rights CLOEXEC/close canaries and actual canceled receive/local close joins are
separate cases. Group 15/16, fork/parent/FD3/concurrent exec, global FD inventory,
PG/SQL/controller and complete native fixture qualification are excluded.

## Build and provenance

A fresh offline build uses the cached authenticated Go archive, compares every
installed Go archive file/inventory before and after invocation, and records a
compact tree digest. Fixed CGO-disabled FreeBSD/amd64 flags omit paths/VCS/build ID.
The complete selected local Go/test/embed set, generated test main, host stage and
reviewed plan are bound to a signed source commit. Two fresh-cache builds must
match before execution admission. The committed pin follows that source commit;
it does not enter its own build inputs. Its original explicit UNBOUND shape is
refused by runtime validation and is replaced by exact measured build bytes in the
final review head. No hash is filled from an installed guest executable.

The host checks clean signed HEAD, actual source-commit ancestry/Git archive bytes,
current source hashes, fixed command/output and the Git-owned binary pin before VM
entry. An input artifact path cannot override expected source/hash/command/plan.
Offline checks do not discover human approval: invoke only after this exact PR is
reviewed/merged. Binary/source changes require a newly reviewed candidate.

## Host stage and evidence release

Explicit `measure-packet` composes the already owned BU preparation lease, current
whole-package audit, fixed artifact upload/readback and one experiment, then the
same VM/SSH/key/source/baseline/timer teardown. No stopped preparation receipt
hands over a guest. Default `prepare` remains non-executing and retains its original
success message. No new CI/native workflow, broad dispatch, service, paid automation
or runtime dependency is added. Package/repository preparation policy is unchanged.

A source/binary/pin mismatch refuses before VM boot. Noclobber/private namespace
and no symlink/overwrite prevent replacement staging. Exact six-case summary,
zero exit and empty stderr are required; PASS-only/skipped/extra/error output
fails. Source and artifact continuity are checked again before outer teardown;
original prepared-source/pin/baseline checks continue after teardown. Inner
`local_measurement_pass` in private failed evidence never overrides overall false
`passed`. No raw kernel PID/group/FD/control/error payload is published as an
ordinary successful receipt. Unknown close or timeout retains failed recovery.

## Actual checks and retained limitations

Host negative tests use independent synthetic pin/source/artifact and fake guest
responses. They verify stale/changed/missing/foreign/aliased sources, binary/plan/
compiler substitution, fixed command/profile/output, source mutation, signed blob
comparison and refusal before VM start. Existing BU inventory/owned-process tests
are rerun for runner integration. Portable exact-argv checks run on the host with
the race detector; native-only source is vetted/static-checked and cross-built.
The dated receipt distinguishes each final lane and exact artifact from native
execution, which remains false. Standard scanner coverage of product packages is
separate from source review/vet of test-only experiment code.

Initial host fixture omitted the standalone packages argument and failed; its
corrected shape passes. Initial static U1000 found the summary constant outside its
native-only test scope. A public selector named Token triggered G101; gate/summary
now live entirely in test sources with a public-selector name, no credential or
scanner-policy exception. The initial Go-list probe attempted the default module
cache and emitted a sandbox denial; final builder uses an explicit private/cache
profile with network module access disabled. Earlier logs/snapshots stay retained.

Source review also found a removed-input error could interrupt private failure-receipt writing after teardown. The final source converts missing/unreadable bindings to false and preserves receipt/recovery writing; its regression passes. The additional signed host-only correction is reflected in the final build source.

The actual primitive measurement has not run. Matching prepared kernel/package/
source/profile and final teardown observations are required before publishing even
this limited result. Installed child source/saved IDs/taint/parent/FD3/credentials,
PostgreSQL/server/socket/target, observer SQL/OS absence, collection SSH, two fresh
installations/different OIDs and full LC/FC/PO/BK/RS/C/M/resource/schema/runtime/
operator/public/browser/performance/release gates remain open. The single-process
root experiment cannot close them. AWS comparison and physical AMD64 performance
remain deferred; QEMU TCG is correctness evidence only.
