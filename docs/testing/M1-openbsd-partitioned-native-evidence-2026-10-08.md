# Partitioned OpenBSD native checkpoint — 2026-10-08

The reviewed partitioned runner now passes the complete OpenBSD SDK/operator
checkpoint. The [independently verified summary](M1-openbsd-partitioned-native-evidence-2026-10-08.json)
records exact sources, full inventory checks, group receipts, executable/report
hashes and teardown. This is local QEMU correctness evidence, not performance
acceptance or M1/C1/C2 closure.

## Sources and runtime

- Core: `a5a4f68e364c38f9e22382f47421853d211df387` (maintainer-merged Core #63).
- Conformance: `48d9eeed92d102b1720e6d96160d25b756a34537` (maintainer-merged Conformance #108).
- Earlier Core: `358c34b09c76031344c9ce579897ef0bab9cfef7`.
- All 544 tracked files match clean checkouts and Git blobs: 175 Core, 254 Conformance and 115 earlier Core.
- Staged manifest SHA-256: `00d7e568edf58f3f1a6ac032c6db8c146c60f2e7ecda6c54b0671037bca1970f`.
- SDK go.sum SHA-256: `7ab18d30b74a83550dbc066adeb0aac17189be98fadca711b3bcc128edb53eaf`.

OpenBSD 7.9 amd64 applies all 34 recorded syspatches through `034_wsdisplay`.
The guest uses Go 1.27.1 with its reviewed archive hash and Python 3.13.14.
Local QEMU TCG supplies four vCPUs and 4096 MiB; persistent owner-only candidate
storage, one-hour per-package/75-minute per-command limits, the four-hour guest
SSH deadline and 32-MiB evidence envelope remain unchanged. OpenBSD's Go race
instrumentation is unsupported and is explicitly reported as such.

## Complete outcomes

| Scope | Verified result |
| --- | --- |
| Current Core ordinary tests | 426 pass |
| Earlier Core ordinary tests | 157 pass |
| SDK ordinary tests and fuzz seeds | 68,276 pass; six expected integration skips |
| Primary SDK/diagnostics | 180/180 pass |
| Process reset | 60/60 pass |
| Independent-fixture isolation | 181/181 pass |
| Lost-response recovery | 77/77 pass |
| Unprivileged startup rejection | 170/170 pass |
| Distinct-revision upgrade/rollback | 120/120 pass |

All **788** client/operator cases match their complete fixed ID/name inventories.
All eight current/earlier Core and probe executable hashes are recorded; current
and earlier product binaries differ. Protected audit/fixture checks, process
shutdown and startup staging cleanup pass through the reviewed operator runners.
The six ordinary-test skips are five separately executed operator integrations
and the deferred performance integration; no skip substitutes for an operator
pass or performance measurement.

## Independent group coverage

Compiler-listed parents must match verified source declarations before execution.
The independent verifier then reconstructs each parent-name SHA-256 assignment,
checks each group's parent hash/count and terminal count, rejects missing or
repeated slots/outcomes, and requires the exact 139-parent union and every child
to belong to its declared family. Parent inventory SHA-256 is
`c580f89c315f8d6b52ce16dedc95d607a891075df72de89f0a1758c51d93d96a`.

| Zero-based slot | Parents | Terminal outcomes |
| --- | ---: | ---: |
| 0 | 10 | 10,782 |
| 1 | 15 | 3,866 |
| 2 | 17 | 12,153 |
| 3 | 16 | 3,133 |
| 4 | 18 | 11,041 |
| 5 | 22 | 7,867 |
| 6 | 25 | 12,877 |
| 7 | 16 | 6,563 |
| Total | 139 | 68,282 |

The SDK's Go sources are identical to the earlier complete FreeBSD reference at
Conformance `1f4563f0411e88c410e46335fca6b54cb3970651`. Beyond the parent check,
every terminal package/test pair matches that entire 68,282-outcome inventory;
no child family disappears through selection. The separate verifier accepts the
real five-parent host fixture receipt and rejects six corrupted-receipt controls.
The raw OpenBSD report is 14,070,752 bytes, SHA-256
`cb9010d5d49979b06945ed17f9cf8361122957bc9025a9a2f5eafd159c0be6a5`.
Raw Go, SDK, audit, response and credential captures are excluded from publication.

## Cleanup and boundaries

The launcher exits zero only after VM teardown and unchanged-baseline verification.
An independent host recheck verifies both compressed and expanded image hashes;
no checkpoint directory or stale failure receipt remains. The earlier
[f71c8e3 retry timeout](M1-openbsd-sdk-partitions-2026-10-08.md) remains historical
failed evidence. The original earlier SDK failure is still unclassified; this
pass establishes no persistent DNS defect or repair.

The complete earlier FreeBSD report remains bound to Core
`ecfa8289e2b114f5d7381d8072525b57dfeeb70d` and Conformance
`1f4563f0411e88c410e46335fca6b54cb3970651`, report SHA-256
`c0d91e202185b7252a434186a186fbe2b1c5a46b0f46812f99d86d96de16cc13`.
It does not qualify this new pair; no combined same-source final native acceptance
is asserted. This documentation commit and future revisions are also not the
executed source pair.

No hosted native job or live AWS call ran. The preparation-only AWS comparison
plan is in [Conformance #109](https://github.com/gonz0w/bsdcloud-conformance/pull/109);
reviewed implementation, exact account/role/endpoints/budget/cleanup confirmation
and explicit execution authorization remain required. Revisit that comparison
before M1 closure. Dedicated native AMD64 performance remains deferred, and
intentional final-candidate client/native/fuzz/artifact/report acceptance remains
open. Existing release and operator issues are retained for those final gates.
