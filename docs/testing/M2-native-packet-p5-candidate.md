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
the test-binary build inputs by adding a scheduling fixture and updating the
existing controller fixtures. Product packet behavior was unchanged, but the complete current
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

The measurement test's exact kernel release changes from p4 to p5. No packet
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

## Host fixture repair and preserved failed candidate

The [first required CI run](https://github.com/gonz0w/aervium-core/actions/runs/38793730184)
on review head `d1bcf7bd30d2d699d1171d79fce5315656cfc33c` failed ordinary
`TestFixtureBothPeersControllerOwnerObserverIntegration` with cleanup unconfirmed.
The initial p5 source `af03f55e45d6db8c0b15db7098da18a203331035` produced
7,904,019 bytes, SHA-256
`0d6634285474edc20662214f0f45a8ae90e89e82d776e5a03380ae57678c584e`;
its two reproducible offline builds did not establish a passing host suite or
native admission. The original fixture passed 100 local repetitions, so that
result does not erase the CI failure.

Like the preceding controller repair, normal host fixture children can reply
before the successful command write commits. The default arrival validator must
continue rejecting such observations. A test-only hooks wrapper delays normal
fixture stdout observation through the real client's write mutex, after its
write outcome and commit or failure. It captures the sole retained client during
the synchronous factory callback, before reader goroutines start. Real subprocess,
read/write, deadlines, cancellation and cleanup still execute. No production
client, observer, fixture or packet implementation changes.

The deterministic delayed-write regression now covers controller and host fixture
scheduling with both successful and failed writes. Existing unscheduled early-reply
rejection remains covered. The corrected test sources are part of the complete
replacement candidate inventory, requiring two new fresh offline builds and a
new pin; the failed CI revision and first build hashes remain historical evidence.

The [second required run](https://github.com/gonz0w/aervium-core/actions/runs/38795545930)
on `2aea2bcf8c5819beaa3ccd87c2f6bf612d85ebfd` passed full ordinary/race,
17 fuzz targets, BSD cross-builds and worker qualification, then failed the copied
observer module's test compilation: `committedFixtureHooksTest` was defined in a
controller file excluded from that module. Its source
`3d996b58cbc5f3fa5428c5566c6627e2cce8c1e1` and reproducible 7,914,457-byte
artifact (`b527b2a7435061f0b7fd773ecd10c97077de57341f1a79ea5e43bfbc4fe71b4f`)
are superseded, unexecuted evidence. Move the unchanged helper into the already
copied fixture test file; no builder allowlist, tool, production source, contract
or scheduling policy changes. Recheck the exact isolated observer path and
reproduce the complete replacement binary again before review.

## Reproduction and checks

The [dated receipt](M2-native-packet-p5-candidate-2026-10-15.json) binds signed
source `bc7445a01aa39d32eb8f307ebc8e3109862b7959`, all 80 selected inputs and the
new generated test main. Both fresh offline caches produce identical full
manifests and the same **7,914,521-byte** artifact, SHA-256
`097ea8276ef11d086f763f1a4a3b31c93beeb41d2ee5dae1c6fced0479b7f106`.
All 15,657 Go archive/tree files match before/after each build. Fixed-pin/source,
actual signed Git archive and current artifact validation pass. The historical
p4 pin rejects this changed tree before native entry, as required.

`make check lint test secrets` passes all 109 foundation tests, including the
existing packet refusal and preparation process tests. The exact manual-dispatch
race regression passes. FreeBSD/amd64 package vet and Staticcheck pass, including
native test sources; the fresh candidate builds compile without execution.
Required final-head CI results belong in the PR. No native observation is supplied
by any of these host/build checks, and no VM was booted.

The affected package passes ordinary and race checks. Thirty repetitions of the
deterministic controller/host-fixture delayed-write and unscheduled early-arrival
regressions pass. All host fixture tests pass five repetitions; the final added
normal-child fault paths separately pass race checks. Final pinned FreeBSD vet
and Staticcheck pass. The receipt distinguishes checks before and after repair;
required final-head CI is still reported separately in the PR.

After relocation, the exact isolated observer path passes ordinary/race tests,
vet, Staticcheck, security/vulnerability checks and all three library cross-builds.
Core focused fixture, controller delayed-write and production early-reply tests
and FreeBSD vet also pass. These checks do not erase either failed required run;
final required CI is recorded against its exact review head in the PR.

## Subsequent scoped execution

The [entry observation and correction review](M2-native-packet-entry-admission.md)
records the later authorized use of this exact candidate: clean same-lease
preparation, entry refusal before all six cases, and complete independent cleanup.
The historical build/CI results above are unchanged; no primitive pass follows from
them. A changed candidate requires separate exact review before another execution.
