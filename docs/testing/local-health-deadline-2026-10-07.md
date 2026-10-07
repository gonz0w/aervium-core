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

Corrected-source native focused verification and a complete reviewed-candidate
FreeBSD/OpenBSD rerun remain pending when this investigation is first committed.
The [clean CLI workflow receipt](https://github.com/gonz0w/bsdcloud-conformance/pull/101)
is a separate passing result at its exact source pair. AWS reference and
dedicated AMD64 performance remain deferred; M1/C1/C2 acceptance is not declared.
