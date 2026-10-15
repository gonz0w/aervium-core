# M2 packet entry refusal and exact environment admission

[Core #267](https://github.com/gonz0w/aervium-core/issues/267) owns the bounded
experimental result; [Core #268](https://github.com/gonz0w/aervium-core/issues/268)
owns its corrected exact-candidate review under parent #110. Requirements
M2-STATE-002, M2-UPGRADE-002, M2-OPS-002 and M2-BUDGET-001 retain their full criteria.

## Actual failed experiment

The [dated observation](M2-native-packet-entry-refusal-2026-10-15.json) records one
explicitly authorized experiment using Core #266's exact signed reviewed head
`0268d2daa7e528be2b0f2b69039c2d792219494b`, identical to canonical
`05f8cec1036b66c2c765962a76df2e108102b682`. The admitted 7,914,521-byte artifact
has SHA-256 `097ea8276ef11d086f763f1a4a3b31c93beeb41d2ee5dae1c6fced0479b7f106`.
The retained source/archive/pin and original pair of offline builds were validated
before entry and again after teardown. No source changed during the experiment.

On one fresh owned QEMU TCG snapshot, rotate bootstrap authentication, collect the
complete package/dependency inventory, verify installed integrity and preserve the
initial **three findings in two packages**, Python 3.12.14 and Expat 2.8.4. The
reviewed removal plan removed 18 unused packages. Authenticated base updates and
reboot produced matching kernel/running-kernel/userland **15.1-RELEASE-p5** and
FreeBSD:15:amd64 ABI. All four admitted runtime archives, manifests, dependency/file
integrity, linked libraries and interpreter-residue checks completed. The fresh
final audit reported **zero findings across all 504 installed packages**. Its
VuXML bytes/hash and independent fetch time remain recorded alongside the original
findings. This is dated package-metadata evidence, not proof of all base/unowned
code safety or a reusable prepared VM.

The staged binary's readback hash matched. Its exact command exited **1**, empty
stderr, with `measurement entry profile` at the combined real/effective UID or
ordered-environment check. Dispatch was accepted, but the directory, harness
kernel/credential gates and **all six primitive cases were not reached**. The
separate preparation version checks do not substitute for those unexecuted gates.
The composed terminal result remains **failed**, with no local measurement pass
or canonical six-case summary. No positive primitive observation is published.

All actual command I/O, child Wait, VM/transport and timer joins completed. The
source, readonly baseline/assets, host interpreter/signer and QEMU executable
remained unchanged. Temporary authentication files were deleted, and an independent
post-teardown probe confirmed the owned loopback SSH listener was absent. Raw
inventories, command streams and process/path details remain private; Git retains
sanitized fields and their hashes. An earlier automatic-review rejection started
no VM; the actual run followed a direct explicit execution-authorization question
and maintainer response.

## Source diagnosis and correction

The old generic error does not reveal actual UID or environment values. The
[official env source](https://github.com/freebsd/freebsd-src/blob/893c7c99b60dd500a1ad30de667713e2400de15a/usr.bin/env/env.c#L181)
sets command-line assignments using libc `setenv`. The
[libc environment rebuild](https://github.com/freebsd/freebsd-src/blob/893c7c99b60dd500a1ad30de667713e2400de15a/lib/libc/stdlib/getenv.c#L282)
walks active internal slots in descending order, including reusable slots; the
assignment sequence is not an enumeration-order guarantee. Source hashes are in
the receipt. This explains an independent failure condition in the ordered-slice
check and is consistent with the native refusal; it is not a native dump of that
process's environment or proof that every other entry predicate passed.

The test-only matcher now accepts exactly `PATH=/usr/bin:/bin`, `LANG=C` and
`LC_ALL=C` once each in any order. It rejects the wrong count before cloning and
sorting, preserving the supplied snapshot. Missing, extra, duplicate, case-changed,
empty, newline/NUL or changed entries fail. UID and environment failures now have
separate fixed redacted messages. No environment contents or credential values
are printed. Root credential/group/taint, directory, exact p5, argv, FD, packet,
case-output, same-lease and deadline guards retain their existing requirements.
Host dispatch and all production sources remain unchanged.

The [exact plan](../milestones/M2-bootstrap-control-plane/native-packet-measurement-plan-v1.md)
requires a new complete signed source/build/binary/pin review before any rerun.
The [replacement build receipt](M2-native-packet-environment-candidate-2026-10-15.json)
records two identical fresh authenticated offline builds from signed source
`649d17451c5bd38e2598537cddf84fd734640b26`: **7,915,026 bytes**, SHA-256
`22bcd131975bd7dc7bbc5e83de8356d596ffdf0a07d58b5004c37585360b0fbc`. All 80 selected inputs and the new generated
test main are bound. All 15,657 installed Go archive/tree files match before and
after each build. Actual signed Git archive/fixed-pin/artifact validation passes;
the executed historical pin refuses these changed inputs before native entry.
Focused environment/dispatch race checks, all 109 foundation tests and FreeBSD
vet/Staticcheck pass. Required final-head CI is linked separately in the PR. The historical failed pin remains addressable in
[Core #266's canonical tree](https://github.com/gonz0w/aervium-core/blob/05f8cec1036b66c2c765962a76df2e108102b682/docs/milestones/M2-bootstrap-control-plane/native-packet-measurement-candidate-v1.json).
No changed candidate executes while preparing this PR.

## Remaining acceptance

All six packet observations remain absent. Installed entry, cross-process
credentials, groups 15/16, inherited FD3/CLOEXEC/concurrent exec, live parent/reap,
PG source/library/target/server/SQL/observer absence, full LC/FC/PO/BK/RS/C/M,
two-install catalog/schema/runtime/operator and release acceptance remain open.
No new helper, module, workflow, service, database or live-system change is made.
AWS comparison and dedicated AMD64 performance remain deferred. QEMU observations
supply no physical performance evidence.

## Subsequent native observation

The merged corrected candidate was executed once under [Core #270](https://github.com/gonz0w/aervium-core/issues/270).
Its exact environment guard passed before a later complete root credential
refusal. The [new observation and launcher review](M2-native-packet-root-admission.md)
retain that result and all six unrun cases. The build/failed observation above
remain historical; the new launcher candidate has not executed.
