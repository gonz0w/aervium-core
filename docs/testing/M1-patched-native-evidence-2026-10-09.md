# M1 patched native qualification — 2026-10-09

The [verified aggregate](M1-patched-native-evidence-2026-10-09.json) passes both BSD
lanes at the same selected, maintainer-merged Go 1.27.2 pair: Core
`5a92996215e3ee5371206a87c87c5547f5bc9cdf` and Conformance
`d6755fb25f7c5937afcae13a2a82acc28c340704`. The earlier Core baseline is the
reviewed security-only `61e714ead7274d7d912cdb48f0d52fd20084393f` from #65;
its product sources precede the developer certificate correction while matching
the selected compiler/module/archive pins. Both native executable hashes differ.

| Lane | Current Core | Earlier Core | SDK terminal outcomes | Client/operator cases |
| --- | ---: | ---: | ---: | ---: |
| FreeBSD 15.1 | 427 pass | 426 pass | 68,276 pass + 6 expected skips | 788 pass |
| OpenBSD 7.9 | 427 pass | 426 pass | 68,276 pass + 6 expected skips | 788 pass |

FreeBSD also passes both Core race suites with the same 427/426 outcomes.
OpenBSD has no supported race-detector claim. Each OS executes 180 SDK/diagnostic/
private-audit, 60 process-reset, 181 fixture/cursor isolation, 77 lost-response
recovery, 170 actually unprivileged startup and 120 distinct-revision upgrade/
rollback checks. The six SDK skips are five operator integrations run separately
in this lane and the deferred measured-performance integration.

Independent verification compares all 619 tracked files with clean checkouts and
exact Git blobs; requires all 60 current Core, 59 earlier Core and 139 SDK parents;
and matches all 68,282 SDK terminal package/name pairs against the complete
reviewed reference. SDK Go sources are identical to that reference. OpenBSD's
eight nonempty groups are independently reconstructed from parent-name hashes;
their exact union, child assignments and receipts pass. All six operator case
inventories match their fixed reviewed names/order. Source, archive/module,
native binary, sanitized report and baseline hashes are recorded in the receipt.

Each local guest uses QEMU TCG, four vCPUs and 4096 MiB. Existing package, command
and guest deadlines remain unchanged. Both launchers exit zero only after guest
teardown and baseline verification. Independent host checks then find no private
checkpoint directories and reverify every pinned image asset and expanded disk.
This is correctness evidence under emulation; it does not measure performance.

The first OpenBSD attempt failed during OS preparation with a DNS-resolution
marker, before product tests and without a passing report. Its private log hash
and failed classification remain recorded. The fresh retry uses unchanged
product tests, selection and deadlines; a private wrapper only adds bounded,
allowlisted DNS diagnostics on failure. A successful retry does not establish a
persistent DNS defect or repair, or convert older failures into passes.

This completes native execution for the selected local developer preview,
pending maintainer evidence review. [The combined qualification](M1-patched-local-qualification-2026-10-09.md)
keeps client/fuzz/artifact results and personal testing separate. No AWS call or
hosted BSD dispatch ran. AWS comparison and dedicated AMD64 performance remain
deferred; M1 closure and released C1/C2 compatibility remain unclaimed.
