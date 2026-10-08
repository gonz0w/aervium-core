# Local OpenBSD SDK test partitions — 2026-10-08

The reviewed Core #62 retry reached the SDK package's one-hour Go timeout.
It produced no passing OpenBSD report. The [sanitized review record](M1-openbsd-sdk-partitions-2026-10-08.json)
retains the exact sources, failure receipt and capacity counters.

## Observed retry

The clean sources were Core `f71c8e39d9874eaed3dea4b1761d4f75138082dc`,
Conformance `48d9eeed92d102b1720e6d96160d25b756a34537` and earlier Core
`358c34b09c76031344c9ce579897ef0bab9cfef7`. All 542 tracked files matched
Git blobs and the independently constructed guest manifest, SHA-256
`45b0ac08e4598b8d612b4bbf693e6867119eb915062c169394181f27740f6de2`.

Patch/package preparation, reboot, current and earlier Core tests/builds, and
SDK bootstrap/module verification/vet completed. The SDK failure receipt records
**44,551 passing and four skipped terminal tests, zero recorded assertion failures**,
`go_package_deadline_exceeded=true`, and no outer command deadline. This proves
the interruption at these sources; it does not qualify unexecuted tests. The
788 separate operator cases had not started. Core progress observations have
no complete passing report at this pair.

The persistent candidate filesystem still had 114,311,745,536 available bytes;
`/tmp` had 3,903,447,040. The old root-space constraint was absent. The disposable
VM was removed and both reviewed compressed/expanded baseline hashes were
independently reverified unchanged. No hosted job or live AWS call ran. The
original earlier SDK failure remains unclassified; this retry does not establish
a repair for the earlier transient DNS failure.

## Complete family partition

For **local OpenBSD SDK ordinary tests only**, the runner verifies the tracked
source hashes and derives package/parent test and fuzz names. It requires the
compiler's `go test -count=1 -json -timeout=3600s -list . ./...` inventory to match
those declarations exactly before executing tests. Build-constrained test
sources fail closed until their inventory support is reviewed. Compiler listing
compiles the suites but does not execute their tests.

Each unique parent name is assigned by the unsigned big-endian SHA-256 value
modulo eight. Nonempty groups execute sequentially with an anchored parent
selector, `-count=1`, the same one-hour package timeout and 75-minute command
timeout. Entire child families and fuzz seed cases execute; a parent shared by
multiple packages belongs to the same group. The whole guest still has its
four-hour SSH deadline. Four vCPUs, 4096 MiB and the 32-MiB report envelope remain.

The runner rejects missing/unexpected parents, children outside the selected
package/parent, duplicate terminal tests/packages, inconsistent package outcomes
and failing groups. It merges the complete parent union into the existing
`conformance_tests` shape. The additional `sdk_test_shards` receipt records the
algorithm, eight slots, complete parent inventory hash, and each nonempty slot's
parent hash/count, terminal count and passed flag. Raw compiler/test `Output`
stays private. Current/earlier Core tests, FreeBSD SDK and hosted execution keep
their existing unfiltered invocation.

At the clean Conformance source above, the host compiler and verified declarations
both list **139 package/parent pairs**, with inventory SHA-256
`c580f89c315f8d6b52ce16dedc95d607a891075df72de89f0a1758c51d93d96a`.
The earlier verified FreeBSD report has 68,282 terminal outcomes; assigning its
families to these slots gives 10,782 / 3,866 / 12,153 / 3,133 / 11,041 / 7,867 /
12,877 / 6,563. These are historical outcome counts, not measured OpenBSD
partition durations or acceptance. No historical weighting controls execution;
the current verified inventory determines all groups.

## Validation and remaining gates

Five new regressions cover complete family/fuzz execution across packages,
compiler/source mismatch and duplicates before execution, missing/foreign/
duplicate/failing outcomes, source changes/build constraints, and unsafe selectors.
All 29 focused native-evidence regressions and all 65 foundation checks pass;
repository hygiene, shell/workflow lint and the secret scan pass. A small real Go 1.27.1 host
fixture passed five parents and ten terminal outcomes across three nonempty
slots, including a fuzz seed and a parent shared across packages. This is selector
integration evidence, not native product acceptance.

The earlier complete FreeBSD report retains Core
`ecfa8289e2b114f5d7381d8072525b57dfeeb70d` and Conformance
`1f4563f0411e88c410e46335fca6b54cb3970651`; its report SHA-256 is
`c0d91e202185b7252a434186a186fbe2b1c5a46b0f46812f99d86d96de16cc13`.
It does not qualify this new pair. After maintainer review, repeat full OpenBSD
acceptance with the partitioned runner and independently verify the inventory,
all outcomes, six operator reports, teardown and baseline hashes. A partition
that still exceeds a deadline fails normally.

Final-candidate client/native/fuzz/artifact/report acceptance remains open. Revisit
the deferred AWS reference comparison before M1 closure; dedicated native AMD64
performance remains deferred. This correction adds no product API, dependency,
C1/C2 promotion or milestone closure. Rollback restores the previous single
unfiltered SDK invocation and its observed timeout risk.
