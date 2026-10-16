# M2 packet candidate — failed preparation observation, October 16

Core [#276](https://github.com/gonz0w/aervium-core/issues/276), parent #110,
records one attempt to execute the exact candidate admitted by merged
[Core PR #275](https://github.com/gonz0w/aervium-core/pull/275). Preparation stopped
at an SSH banner timeout before package mutation or binary upload. **All six
replacement primitive cases are NOT_RUN; aggregate qualification remains open.**
Requirements: M2-STATE-002, M2-UPGRADE-002, M2-OPS-002, M2-BUDGET-001. Authority:
[exact measurement plan](../milestones/M2-bootstrap-control-plane/native-packet-measurement-plan-v1.md),
[BU preparation contract](../engineering/native-builder-upkeep-v1.md) and
[LC staged admission](../milestones/M2-bootstrap-control-plane/catalog-installed-fixture-custody-v1.md).
This is a terminated negative preparation observation, not a native packet result.

## Exact candidate and preflight

Canonical merge `0dc932c84c7c898438c6ac2f1a00dfcb8e80e5ed` has the exact tree of
retained SSH-signed reviewed head `feb797a12910d3bee59bbdf2e7f98f2314ae4304`.
GitHub reports the canonical signature verified with reason `valid`; local SSH
verification of the reviewed head passes. Execution retained that clean reviewed
head and the ancestry of signed implementation source
`c5b1ad3762fde7efef3889576feec2932497c920` through final independent custody checks.
Only then was the documentation branch created from canonical main.

The admitted artifact is **7,925,033 bytes**, SHA-256
`854e8672ecfddfcf2275473036c76381c928e3d6a1d2a2be7b5d6c0a079d452e`.
Both previously reproduced binaries and complete candidate manifests remain equal.
Actual signed Git archive, fixed pin, selected source hashes, host interpreter and
signer authority, four runtime archives and readonly baseline/assets passed
preflight. The [sanitized receipt](M2-native-packet-preparation-observation-2026-10-16.json)
binds those identities and the private terminal receipt hash. Preflight does not
prove guest runtime installation or permit reuse of an old preparation lease.

## Actual preparation and failure

One fresh disposable FreeBSD/amd64 QEMU TCG snapshot used four vCPUs, 4096 MiB,
loopback SSH and no host shares/VNC. The guest booted, its temporary transport key
rotated and the initial package/dependency/reverse-dependency inventory and
repository trust provenance were captured. Initial package-file integrity
completed with exit 0 and empty stderr.

The fresh advisory audit, fetched at **2026-10-16T00:20:37Z**, reported three
findings in two packages: Python `python312-3.12.14` and Expat `expat-2.8.4`.
The receipt retains the reported CVEs, report hash and authenticated compressed/
uncompressed advisory artifact hashes. These are initial findings, not a clean
final audit or a new disposition of broader tooling issue #76.

The source-owned removal planner selected 18 unused packages. An independent
post-run parse of the captured inventories reproduces that selection and its
recorded inventory hash. The next command, index 23, attempted the existing
**deletion dry run**. SSH exited **255**, with zero stdout and exactly:

```text
Connection timed out during banner exchange
```

The recorded stderr has its original CRLF termination. The source-owned SSH
invocation uses `ConnectTimeout=5`; its existing timeout was not changed. There
is no dry-run output, completed dry-run validation or remote shell result. The
receipt records `phase: removal-plan`, `package_mutation_started: false`,
`packet_measurement: null` and overall `passed: false`. The cause beyond this
banner timeout is undetermined; no guest probe, restart, retry or host-process
interference was performed.

| Stage | Actual result |
| --- | --- |
| Initial inventory, repository provenance and file integrity | Completed; file check exit 0, empty stderr. |
| Initial current advisory audit | Three findings in two packages; retained. |
| Deletion dry run | SSH banner timeout; no dry-run result. |
| Package removal, authenticated base update and reboot | NOT_RUN; no package mutation started. |
| Matching p5 kernel/running/userland profile | NOT_OBSERVED in this attempt. |
| Guest runtime archive/manifests/dependency/library/residue checks | NOT_RUN. |
| Final inventory and clean current audit | NOT_RUN; no final package count or zero-finding claim. |
| Binary upload and ABI/LIMITS/TRUNCATION/EMPTY_EOF/RIGHTS/CANCEL | NOT_RUN, all six. |

## Independent teardown and unchanged inputs

The terminal receipt contains 24 joined command I/O records and 25 joined owned
child waits. The controller's actual VM/transport/reader/writer/timer/Wait joins
completed; it was not aborted. Independent checks confirmed removed temporary
keys/configuration, connection refusal at only this attempt's owned loopback SSH
port, unchanged QEMU executable, readonly baseline, source binding, interpreter,
signer authority and pinned signed archive/binary. Reviewed HEAD was retained,
tracked source remained clean and its tree still matched the canonical merge.
Attempt storage contains numbered streams and the final receipt only. No live or
reusable lease remains. Raw private inventories, process IDs, transport endpoints
and authentication material are excluded from Git.

The three positive-publication predicates are false: no exact native success
summary, no successful native command and no six-case packet result. These are
expected consequences of the preparation failure; passing teardown cannot turn
this attempt into primitive success. Earlier [four quiet passes/two failures](M2-native-packet-record-semantics.md)
and the older [entry](M2-native-packet-entry-admission.md)/[root](M2-native-packet-root-admission.md)
refusals remain attached to their own exact candidates.

## Recovery boundary and remaining acceptance

Review this failed receipt before a future attempt. The candidate binary, bound
source/profile/plan, SSH settings and deadlines remain unchanged. A future run
must start a fresh exclusive lease and repeat complete preparation; no partial
resume, reused audit or silent changed-source retry is permitted. If a launcher,
timeout, source, profile or binary change becomes necessary, prepare and review
its exact replacement through the existing staged admission before execution.
The next bounded action is a fresh attempt of this unchanged admitted candidate;
no new product implementation or installed collection is admitted by this record.

Root measurement chroot lookup is not LC03 private-account-file absence or LC04
restricted installed-entry proof. Installed tools, FD3/cross-process/groups 15/16,
parent/reap/concurrent exec, PostgreSQL/source/library/target/SQL/observer absence,
two-install/full LC/FC/PO/BK/RS/C/M/resource/schema/runtime/operator/public/browser/
release acceptance remain open. AWS comparison and dedicated AMD64 performance
remain deferred. This evidence-only change adds no workflow, paid automation,
dependency, service, deployment or live-system change. GitHub owns live status.
