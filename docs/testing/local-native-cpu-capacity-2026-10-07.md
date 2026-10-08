# Local native CPU-capacity investigation — 2026-10-07

**October 8 follow-up:** the [local checkpoint status](M1-local-native-status-2026-10-08.md)
verifies the merged pair on FreeBSD completely; OpenBSD remains unqualified
after an SDK-phase failure without a usable command receipt. The records below
retain their historical sources and results. No final M1/C1/C2 acceptance is declared.

The reviewed full local checkpoint selected Core
`89c643ba967bc7dfcd66c7606c270a8884c1404a` and Conformance
`fb5078c53427c3bc959dd9bda3c87f1fbc0f144a`, with earlier Core
`358c34b09c76031344c9ce579897ef0bab9cfef7` for upgrade/rollback.
The source checkouts remained clean and frozen during execution.

## Interrupted FreeBSD attempt

The two-vCPU/4096-MiB FreeBSD QEMU run reached Conformance ordinary tests
after current/earlier Core ordinary and race stages. The SDK package hit the
approved one-hour Go package deadline. The sanitized receipt records 23,670
passing terminal test outcomes, four skips and no assertion failure; the outer
command deadline did not fire. These partial outcomes do not qualify the
checkpoint. No passing native report was published. VM teardown completed and
the unchanged builder baseline was reverified.

The [aggregate JSON](local-native-cpu-capacity-2026-10-07.json) retains the
exact-source failure receipt. Earlier evidence and interrupted attempts remain
historical; they are not relabelled as current-candidate passes.

## Proposed local resource profile

Both pinned Go wrappers set `GOMAXPROCS=4`, while the local launcher supplied
only two virtual CPUs. The candidate uses four virtual CPUs and retains
4096 MiB. A shared `LOCAL_VM_PROFILE` supplies the QEMU resource arguments
and local evidence metadata, avoiding inconsistent provenance. Hosted VM
resources retain their existing two-vCPU profile.

The one-hour package, 75-minute command and four-hour guest deadlines remain
unchanged. Every declared test and all 788 separate SDK/operator cases remain
required. API/cleanup deadlines, release fuzz durations/workers, real-expiry
CLI isolation and dedicated performance gates retain their existing bounds.

## Four-CPU diagnostic and remaining work

An unfiltered SDK-only diagnostic on the same frozen sources also reached the
one-hour package deadline: **52,739 terminal outcomes passed**, six integration
tests skipped, and no terminal test failure was recorded before interruption.
Only 114 of 139 declared parent tests had terminal outcomes. The package reported
3600.174 seconds; the command took 3974.882 seconds including its cold build and
remained inside the 75-minute outer limit. More CPUs alone do not qualify this
checkpoint or establish that the remaining tests pass.

Independent verification checked all 527 staged source hashes against the exact
Git blobs and clean host checkouts, the actual four guest CPUs, pinned Go 1.27.1
archive/version, unique guarded terminal outcomes and the six expected skips.
The aggregate JSON preserves this **failed, partial** result and its hashes.
Raw output, download notices and response bodies are discarded before export.
The guest was destroyed and its unchanged builder baseline reverified.

The existing native JSON format already requires **10,223,081 bytes** for these
partial SDK outcomes alone. The old 4-MiB envelope would reject a complete report
even if the tests finished. The candidate raises the still-bounded envelope to
32 MiB, leaving room for the remaining SDK matrices, both Core revisions and
788 operator cases. Tests cover an expanded inventory, the exact byte boundary,
oversized input rejection before parsing and malformed/non-object JSON. All
candidate/profile/provenance checks and credential-like label guards remain.

Four role-rejection matrices still ran serially; a fifth used parallel cases in
the same fixture. The paired Conformance change applies parallel cases to all
five while keeping every scenario, ordered request bound and assertion unchanged.
Its focused host race run passes all 4,570 outcomes. This is a scoped concurrency
correction, not measured native acceptance for the changed fixture. The exact
merged pair still needs a fresh complete native run with all 139 declared tests
and all 788 operator cases. No timeout, fixture, case or assertion is waived.

The candidate launcher also boots OpenBSD with four observed guest CPUs, private
SSH rotation and clean VM/baseline teardown. This is a boot check only. The
original OpenBSD full attempt stopped in `guest-sdk-tests-build` without a usable
failure receipt, so its cause remains unclassified. An earlier foundation-only
failure was not reproduced by a traced focused check; its original receipt remains
preserved. Neither interrupted OpenBSD attempt qualifies the candidate.

AWS reference, dedicated AMD64 performance and M1/C1/C2 acceptance remain open.
