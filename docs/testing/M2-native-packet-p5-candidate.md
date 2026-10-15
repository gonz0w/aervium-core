# M2 packet primitive p5 replacement candidate

Review outcome under [Core #265](https://github.com/gonz0w/aervium-core/issues/265),
parent #110; M2-STATE-002, M2-UPGRADE-002, M2-OPS-002 and M2-BUDGET-001. The
[exact plan](../milestones/M2-bootstrap-control-plane/native-packet-measurement-plan-v1.md)
and [fixed candidate](../milestones/M2-bootstrap-control-plane/native-packet-measurement-candidate-v1.json)
retain the admitted LC stage-2 six-case single-process boundary.

## Why replacement is necessary

Merged [Core #262](https://github.com/gonz0w/aervium-core/pull/262) admitted only
its exact p4 source/binary/plan. Its original pin, build evidence and lack of native
results remain historical at canonical `fee5405`; they do not admit p5. Fresh
preflight on October 15 found the October 14 p5 corrections before any VM boot.
The current preparer authenticates updates/reboots before executing a measurement,
so using that process with the exact p4 harness would not qualify a p5 kernel.
There was no VM, patch/install attempt or native test failure in this preflight.

Merged [Core #264](https://github.com/gonz0w/aervium-core/pull/264) also changed
two controller test inputs and added a scheduling fixture in the test-binary
build graph. Product packet behavior was unchanged, but the complete current
source inventory/generated test main and binary must be rebuilt and reviewed.
Historical pin validation must continue refusing changed inputs.

## Current upstream review

The following October 14 primary notices identify p5 corrections:

- [EN-26:25.tzdata](https://www.freebsd.org/security/advisories/FreeBSD-EN-26:25.tzdata.asc): timezone data.
- [EN-26:26.hastd](https://www.freebsd.org/security/advisories/FreeBSD-EN-26:26.hastd.asc): HAST protocol handling.
- [EN-26:27.tcp](https://www.freebsd.org/security/advisories/FreeBSD-EN-26:27.tcp.asc): TCP timer scheduling.
- [SA-26:70.tcp](https://www.freebsd.org/security/advisories/FreeBSD-SA-26:70.tcp.asc): RACK TCP correction.
- [SA-26:71.sound](https://www.freebsd.org/security/advisories/FreeBSD-SA-26:71.sound.asc): sound buffer lifetime correction.
- [SA-26:72.bhyve](https://www.freebsd.org/security/advisories/FreeBSD-SA-26:72.bhyve.asc): bhyve device model corrections.

The complete [source comparison](https://github.com/freebsd/freebsd-src/compare/e38a7085f3a8ecd317c947591fe42b5ca9ab317b...893c7c99b60dd500a1ad30de667713e2400de15a)
from the previously reviewed packet snapshot to current releng/15.1 has twelve
commits and 47 changed paths, including all multi-commit sound/bhyve fixes.
Its complete file list excludes the previously inspected socket/local-option,
Unix socket kernel/syscall and manual paths. The existing ABI/flag/EOF/rights
expectations remain hypotheses for actual measurement. Git source comparison
cannot establish guest binary provenance or a native passing result. Downloaded
notice hashes are provenance observations, not a claim that this PR authenticates
installed OS update signatures; the admitted preparation stage must still do that.

## Exact scope and review gate

Only the measurement test's exact kernel release changes from p4 to p5. No packet
syscall, decoder, identity, FD accounting, root/env/argv/Dir gate, six-case expected
output, per-pair/test/host deadline, preparation or teardown policy changes.
The offline builder retains complete archive/tree authentication before/after
build, fresh caches, fixed FreeBSD/amd64/CGO-disabled flags and source binding.
Two identical fresh builds and the final fixed-pin/source/archive validation are
recorded with the final candidate evidence; builds execute no guest.

A new exact source/build/binary/plan is a security admission boundary under
[LC implementation/native admission](../milestones/M2-bootstrap-control-plane/catalog-installed-fixture-custody-v1.md#implementation-and-native-admission).
This PR stops for maintainer review/merge before that candidate can execute.
The later explicit same-lease measurement requires current whole-package audit,
exact p5 and independent VM/SSH/key/source/baseline/timer teardown; a newer patch
requires another reviewed target instead of widening this gate.

No installed helper, database, catalog result, public/durable product runtime,
service, deployment or live-system change. Native observations remain absent;
complete LC/FC/PO/BK/RS/C/M, two-install, schema/runtime/operator/release gates stay
open. AWS comparison and dedicated AMD64 performance remain deferred. QEMU
correctness observations cannot establish physical performance acceptance.
