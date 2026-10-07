# Native race health-test investigation — 2026-10-07

The full local FreeBSD checkpoint at Core
`e1513f6c12e1b088d73356e7aba3f33f72770eda` / Conformance
`c14d23e2d969629de3b5ec45d4ec3962af78a013` stopped during Core race tests.
Its sanitized receipt records **424 passing terminal test events, one failing
test event and no skips**. The failed top-level test is
`TestHealthReportsAuditFailureAndRecovery`. Neither the command deadline nor
the Go package deadline fired. No passing native report was published; the VM
was destroyed and its baseline reverified.

The receipt retains the test name, not the raw assertion or response. The exact
cause of that full-suite failure is therefore not established. The original
test passes **100 local race repetitions** and **20 isolated FreeBSD race
repetitions**. The latter used pinned Go 1.27.1 and completed its test/build
command in 357.736 seconds; fixed diagnostic categories found no HTTP/context
deadline, audit-state/counter/recovery/shutdown assertion or race-detector marker.
That disposable VM was also removed. These are focused diagnostic results,
not replacement full native acceptance.

Separately, the health test helper imposed a one-second HTTP client deadline.
A new regression delays connection establishment by 1.1 seconds, then uses the
existing fixture's verified TLS and health contract. With the original helper
it deterministically fails with client/context deadline markers. A bounded
five-second helper allowance makes the same regression pass; it matches the
existing longer client allowance elsewhere in this test package. Five race
repetitions each of slow TLS, aggregate/routing and failure/recovery checks pass,
as do the prescribed focused package verification and security checks.

Only the test helper and its regression change. The existing audit failure,
short-write, panic, recovery, readiness, routing and disclosure assertions stay
enabled. Production handlers, TLS verification, listener/write deadlines,
operator inventories and measured-performance thresholds are unchanged. This
hardens a demonstrated test deadline limitation; it does not claim an identified
product health/audit bug or a uniquely proven cause for the earlier failure.

The corrected focused FreeBSD run at signed Core
`79c70b5a6887926dca349f815619871aa502c8e4` passes **30 race repetitions**:
ten each of `TestHealthClientAllowsSlowVerifiedTLSConnection`,
`TestHealthAggregatesAndRouting` and `TestHealthReportsAuditFailureAndRecovery`.
The command uses `-race -count=10 -timeout=15m -json` and the exact three-test
selection, completing in 391.715 seconds including its cold build. It records
one passing package, no failed/skipped test events, no race/deadline markers
and no audit-state/counter/recovery/shutdown assertion markers. This elapsed
time is diagnostic execution under QEMU TCG, not measured product performance.

Independent verification requires the exact three names and ten passes per
name, successful command exit, private-log hashes matching the receipt and
all 164 tracked guest file hashes matching both the source manifest and Git
objects at that signed commit. The guest reports `go1.27.1 freebsd/amd64` and
the reviewed archive SHA-256
`9761194512938a640948ae5ba273df73a441f4229ea21a1503937e55c69bf107`.
The source-manifest SHA-256 is
`1a65c87f9cdc0cbd0d2634881234ac80a27e3b95f220e8737a2ea5b13ec8ae34`;
the private diagnostic receipt SHA-256 is
`1309e77ac56a8bc1534b20c43f1d667be8ffa46f00e5e11527e8e7996a1346c3`.
The host tracked source remains clean throughout; the disposable VM is removed
and its baseline reverified. This result is added in a subsequent documentation
commit without changing the tested Go source, tests or toolchain inputs.

A complete reviewed-candidate FreeBSD/OpenBSD rerun remains pending.
The [clean CLI workflow receipt](https://github.com/gonz0w/bsdcloud-conformance/pull/101)
is a separate passing result at its exact source pair. AWS reference and
dedicated AMD64 performance remain deferred; M1/C1/C2 acceptance is not declared.
