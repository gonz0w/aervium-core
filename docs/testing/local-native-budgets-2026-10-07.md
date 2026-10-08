# Local native qualification timeout investigation — 2026-10-07

The selected local checkpoint uses maintainer-merged Core
`34a0f0635980f5dd1a2b07cf21cf7cf5d189d3fc` and Conformance
`99928f8f71bde59e7744e185c79c2aaf50bed035`, after Conformance #99 closed the
23-operation raw GET/POST coverage gap. These sources remain clean and unchanged
in the qualification checkouts. The test-runner correction is isolated in a
separate worktree; it does not qualify a different product revision.

## Interrupted native attempt

The FreeBSD QEMU run stopped in `guest-sdk-tests-build` and published no passing
native report. The original helper discarded failed command output before VM
teardown. A separate disposable FreeBSD SDK-stage reproducer retained protected
synthetic diagnostics and verified teardown and the unchanged builder baseline.
It executed the same source and pinned Go 1.27.1 with the original test invocation.

| Step | Result | Observed command seconds |
| --- | --- | --- |
| Core toolchain bootstrap | Pass | 91.618 |
| SDK toolchain bootstrap | Pass | 83.285 |
| SDK module verification | Pass | 1.226 |
| SDK vet | Pass | 500.530 |
| SDK ordinary tests | Interrupted by Go's default ten-minute package timeout | 811.022 including build overhead |

There were **4,669 passing terminal test assertions and one integration skip**
before interruption. `TestKeyMutationWalkSDKSequenceAndCleanup` was still running
after 6 minutes 51 seconds; its field/cleanup scenarios had not completed.
No product assertion failure was identified before the package timeout.
This does not establish that all remaining tests pass. The reproducer is a
diagnostic lab, not full native acceptance or a replacement for the six suites.

## Bounded local profile and diagnostics

The local launcher now explicitly forwards `--local` to the native guest runner.
Its component tests receive a **one-hour Go package timeout and 75-minute outer
command timeout**, within the existing four-hour guest deadline. Native hardware
keeps an explicit ten-minute Go package timeout and 30-minute command timeout.
Current/earlier Core ordinary and supported race tests, and every Conformance
test, still execute without a test-name filter. The selected profile is included
in the report and must match the host's expected backend before publication.

Failed commands retain only their category, exit/deadline classification, terminal
test counts and validated top-level failure names. Local execution can retrieve
that bounded sanitized receipt before destroying the VM. Command arguments,
subtest names, assertions, response bodies and credentials are excluded. A new
attempt removes stale failure and success receipts. Failed execution still blocks
acceptance; missing or malformed diagnostics cannot produce a passing report.

The focused regressions cover both budgets, the reviewed previous-Core wrapper,
retained all-test/race flags, nonzero/outer-timeout failures, malformed JSON events,
credential-like labels, rejected extra fields and receipt permissions/freshness.
Full native qualification must be repeated after maintainer review of the runner.

## Other checkpoint boundaries

The concurrent official-client attempt passed all **63 workflow checks**, including
four real 900-second expiry observations and public/process/VM cleanup. Its
overall 30-minute isolation deadline failed, so the attempt remains unqualified.
The expiry ages were 1007.657, 991.781, 975.353 and 975.347 monotonic seconds;
both identity and IAM reads returned `ExpiredTokenException` for each client and
trust path. Repeat the lab by itself with its unchanged deadline and isolation
controls, after the native/fuzz workload has ended. A second attempt after those
workloads ended failed with `TimeoutExpired` before any workflow cases were
reported. Its cause still needs diagnosis; neither attempt qualifies this source
pair. Do not relabel these failures as accepted evidence or broaden the CLI's
approved private isolated-use exception.

API/cleanup deadlines, fuzz durations/workers, security assertions and the
dedicated performance gate are unchanged. AWS reference and dedicated AMD64
performance remain deferred and unfulfilled. This correction does not complete
M1 or promote C1/C2 compatibility.

## October 8 follow-up

The [reviewed OpenBSD retry and complete-family partition correction](M1-openbsd-sdk-partitions-2026-10-08.md)
records a later one-hour SDK deadline. Local OpenBSD now groups all SDK families
with coverage checks; the budgets remain unchanged. The unfiltered invocation
above describes the October 7 implementation and its historical evidence.
