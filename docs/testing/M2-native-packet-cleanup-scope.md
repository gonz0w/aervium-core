# M2 packet measurement — cleanup observation and scope correction

Core [#278](https://github.com/gonz0w/aervium-core/issues/278) records a fresh
attempt of the unchanged #275 candidate after merged #277 recovery review.
Core [#279](https://github.com/gonz0w/aervium-core/issues/279) reviews the exact
cleanup-scope replacement. Parent #110; requirements M2-STATE-002,
M2-UPGRADE-002, M2-OPS-002, M2-BUDGET-001. Authority: admitted
[LC stages](../milestones/M2-bootstrap-control-plane/catalog-installed-fixture-custody-v1.md),
[packet profile](../milestones/M2-bootstrap-control-plane/catalog-native-packet-profile-v1.md)
and [exact plan](../milestones/M2-bootstrap-control-plane/native-packet-measurement-plan-v1.md).
The actual aggregate remains **failed**. The corrected candidate has not executed.

## Exact fresh attempt

The [sanitized observation](M2-native-packet-cleanup-observation-2026-10-16.json)
binds reviewed signed head `feb797a12910d3bee59bbdf2e7f98f2314ae4304`, canonical
#275 merge `0dc932c84c7c898438c6ac2f1a00dfcb8e80e5ed`, signed source
`c5b1ad3762fde7efef3889576feec2932497c920`, and the 7,925,033-byte binary SHA-256
`854e8672ecfddfcf2275473036c76381c928e3d6a1d2a2be7b5d6c0a079d452e`.
The canonical/reviewed trees match; local SSH and GitHub canonical signature
checks pass. Actual signed archive/ancestry/pin, both reproduced binaries/full
manifests, host runtime/signers, runtime archives and readonly baseline were
verified before entry. Reviewed HEAD and tracked source stayed unchanged until
independent post-run checks completed.

[Core PR #277](https://github.com/gonz0w/aervium-core/pull/277) merged as
`d6617d0613fc6247daab06a879f316eb31c7826b`, equal to its signed reviewed head
`47695ecebab66cc18251277fdb16d855d3b2b5e5`. It preserves the earlier
[SSH preparation refusal](M2-native-packet-preparation-observation-2026-10-16.md)
and recovery boundary. This attempt used a new exclusive lease and the original
SSH settings/deadlines, with no partial resume or changed-source retry.

The fresh initial inventory/file-integrity/current audit completed; the audit
retained three Python/Expat findings. Checked removal deleted 18 unused packages.
Authenticated pkgbase update/reboot reached matching kernel/running/userland
15.1-RELEASE-p5 and FreeBSD:15:amd64. Four exact runtime archives, manifests,
dependencies, file integrity, executable/library hashes and interpreter-residue
checks completed. The fresh final audit at **2026-10-16T02:18:27Z** reported
zero findings across **504 packages**. Both advisory fetches and original findings
remain recorded; this does not close the broader #76 disposition.

## Actual result and limits

All unchanged entry guards passed and all six named case bodies completed.
Normal terminal output names only two deferred cleanup failures, with no raw
predicate, known-descriptor closure, panic or test-timeout failure:

```text
--- FAIL: TestNativePacketMeasurement (0.07s)
    --- FAIL: TestNativePacketMeasurement/TRUNCATION (0.01s)
        packet_measurement_freebsd_amd64_test.go:97: measurement pair uncertainty retained
    --- FAIL: TestNativePacketMeasurement/EMPTY_EOF (0.00s)
        packet_measurement_freebsd_amd64_test.go:97: measurement pair uncertainty retained
FAIL
```

| Case | Exact-candidate observation |
| --- | --- |
| ABI | Quiet subtest completed without reported failure, including flags and independent one-group ancillary oracle. |
| LIMITS | Quiet subtest completed without reported failure, including eight records each way and terminal ninth send. |
| TRUNCATION | All body predicates completed: short-read prefix/tail, raw oracle, oversized rejection and missing-EOR/sticky rejection. Case FAIL at deferred whole-registry check. |
| EMPTY_EOF | All body predicates completed: control-only/raw oracle, shutdown EOF and terminal endpoint rejection distinct from EOF. Case FAIL at deferred whole-registry check. |
| RIGHTS | Quiet subtest completed without reported failure: three CLOEXEC/closed canaries and rejected payload. |
| CANCEL | Quiet subtest completed without reported failure: receive entry/return, original cancellation and known local cleanup. |

These are predicate observations, not a dump of raw ancillary fields or retained
pair identities/counts; those values were not emitted. Each failing case reports
only `measurement pair uncertainty retained`. The native command exited **1**,
empty stderr; no canonical six-case success summary exists. `packet_measurement`
is null and aggregate `passed` is false. Body completion cannot waive cleanup or
qualify the complete native profile.

All 66 command I/O records and 67 owned child waits joined. Independent actual
VM/transport/reader/writer/timer/Wait checks, removed temporary keys/config,
absence of only the owned SSH listener, unchanged runtime/signer/QEMU/baseline/
source/pin/binary and clean retained reviewed HEAD passed before edits. The lease
is terminated; only numbered streams and final receipt remain. Private receipt
SHA-256 `5f841d58b6d361d5793984f8913f76e8b6f9ac586084469f79e1f617c6a587df`
is retained without raw inventories/PIDs/transport/key material.

## Source diagnosis and corrected ownership checks

Both failing bodies acquire two pairs before returning. Their cleanup callbacks
run in reverse registration order. The old pair cleanup closes its own pair and
probes all its known descriptors, then checks the **entire** native pair registry.
When the second pair cleans up, the first pair is still legitimately registered
and awaits its own cleanup. Thus the source contains an independent false-positive
condition at exactly the reported guard. This is source/ordering analysis, not a
measurement of unreported registry pointers.

Go 1.27.2's authenticated archive contains `src/testing/testing.go`: its Cleanup
contract and `runCleanup` implementation specify and implement last-added-first
execution. File SHA-256
`27c59df1832eae458ab8d2d4b6a6252bbd1ea2a3001734910d1ce2decff16f81`
is covered by the complete archive/tree authentication. No external framework or
replacement cleanup mechanism is introduced.

The replacement keeps every per-pair known-descriptor EBADF check. After close,
it requires **that exact pair** absent from the retained registry. A case-level
cleanup registered before acquisition runs last and requires the **whole registry
empty**, including acquisition/Fatal paths. A retained uncertain pair still fails
its own check and the final global check. No native pair/endpoint uncertainty is
cleared, ignored or forcibly unrooted. No close is retried to handle reused FDs.

Only the measurement Go test changes. All six case bodies, raw predicates,
production transport/endpoint/pair code, strict EOR/identity/size/EOF rules,
original root/env/argv/kernel guards, two-pair cap and five/20/30-second/BU bounds
remain unchanged. The existing two-pair cases are the direct regression: their
corrected native execution is pending exact source/build/binary/plan review.
The actual registry/types are FreeBSD/amd64-only; host race/static/cross checks
cannot substitute for that native regression or turn this failed receipt green.

## Exact replacement review and remaining gates

The [replacement receipt](M2-native-packet-cleanup-candidate-2026-10-16.json)
binds signed source `0a097f2082a0ca24bca9014531a3c854814adfaa`, two authenticated fresh-cache
builds, full equal manifests and **7,929,716-byte** binaries, SHA-256
`3cf0d3544b04ca723960f52df92f606e3a6cb150b101c55f2269caba0b213b45`. The generated test main is unchanged; the
fixed pin binds the changed test and exact cleanup plan/profile. All 80 selected
inputs and 15,657 Go archive/tree files are authenticated. Actual source archive/
ancestry/pin/binary validation and old-pin refusal are checked. Focused host race,
FreeBSD vet/Staticcheck and 110-test source foundation/lint/scanner checks pass;
required final-head CI is linked in the PR. No changed candidate or guest probe
has executed. Maintainer exact review/merge precedes another fresh experiment.

Historical [record-semantics failures](M2-native-packet-record-semantics.md),
[entry](M2-native-packet-entry-admission.md), [root](M2-native-packet-root-admission.md)
and preparation refusal receipts remain unchanged. The measurement chroot lookup
chain still does not prove LC03 private-account-file absence or LC04 installed
restricted entry. Installed tools/FD3/cross-process/groups 15/16/parent/reap/
concurrent exec, PG/source/library/target/SQL/observer absence, two-install/full
LC/FC/PO/BK/RS/C/M/resource/schema/runtime/operator/public/browser/release gates
remain open. AWS comparison and dedicated AMD64 performance remain deferred.
No runtime dependency, workflow, paid automation, service or live-system change.
GitHub retains live status and dependencies.
