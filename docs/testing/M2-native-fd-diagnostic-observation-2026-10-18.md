# M2 descriptor diagnostic observation — October 18

**SELF_TABLE passes; STDIO_EXEC fails with CHILD_LAYOUT_PSEUDO; four later cases
are NOT_RUN.** All independent outer cleanup and unchanged-input checks pass.
There is no canonical success summary or aggregate native qualification.

Core [#299](https://github.com/gonz0w/aervium-core/issues/299), parent
[#110](https://github.com/gonz0w/aervium-core/issues/110). Requirements
M2-STATE-002, M2-UPGRADE-002, M2-OPS-002, M2-BUDGET-001. The
[sanitized receipt](M2-native-fd-diagnostic-observation-2026-10-18.json) records
the exact candidate, failed outcome, case boundaries, audit facts and independent
teardown predicates. GitHub owns live status and dependencies.

## Exact reviewed candidate and one attempt

Maintainer-merged [Core PR #298](https://github.com/gonz0w/aervium-core/pull/298),
canonical `e67718ce301fefb7260fb62cf30d284942139229`, has an identical tree to retained signed
review head `88f0b14af6a332b00352deb7b04b39840c6485cc`. Canonical GitHub signature and local
review/source SSH signature checks pass. Signed implementation source
`c5ea88ad4279d63d49334ec9b9ae01f4f95961e5` remains an ancestor of the retained execution
head; squash history does not replace this strict source/archive proof.

Actual signed archive bytes, all **113 selected inputs**, the
[original diagnostic pin](https://github.com/gonz0w/aervium-core/blob/e67718ce301fefb7260fb62cf30d284942139229/docs/milestones/M2-bootstrap-control-plane/native-fd-measurement-candidate-v1.json), reproduced binary,
host interpreter/signers, four runtime archives and immutable baseline/assets
were authenticated before entry. The artifact is **9,229,360
bytes**, SHA-256 `889d4b1bd1b72a70ad79f6b20bf19eeb86280da9b0c1579bb07cd91b865390e4`. The
[prior build-only receipt](M2-native-fd-diagnostic-candidate-2026-10-18.json)
remains historical and unchanged.

One fresh QEMU TCG snapshot used four vCPUs/4096 MiB, loopback SSH and no
shares/VNC. The temporary key rotated before mutation. The initial audit retained
3 findings in
2 packages;
the checked removal plan deleted 18
unused packages. Authenticated update/reboot reached matching kernel/running/
userland **15.1-RELEASE-p5**, ABI **FreeBSD:15:amd64**. Exact runtime archive
readbacks/manifests/dependencies, package-file integrity, executable/library/
repository and interpreter-residue checks completed.

Final fresh audit at **2026-10-18T16:28:22Z**:
**zero findings across 504 packages**.
Initial findings and both advisory fetches remain evidence. Completed preparation
stages do not make this failed composed attempt a passing standalone preparation
or live/reusable lease. Broader tooling/advisory gate #76 stays open.

The exact binary was uploaded once with the reviewed noclobber namespace, mode
and hash readback, then invoked with fixed root/env/argv/Dir. No extra guest
probe, fallback, changed source or second invocation occurred. No database started.

## Actual result and observation limits

Native exit **1**, **235 stdout bytes**, empty stderr;
stdout SHA-256 `79c3ab841364cb0a6d6baa8878c369e6988be8261bc922910e250b9db5093187`. Private record
65 retains the original stream. The parent reports only:

```text
stdio actual exec/EOF/Wait/watch measurement child rejected: CHILD_LAYOUT_PSEUDO
```

Controller fd_measurement remains null, prepared is unset and aggregate passed
is false. The fixed code proves the pseudo-vnode whitelist failed; it reveals
no particular raw row, pathname, credential prison state or access flags.

| Case / Test Design lane | Actual result and boundary |
| --- | --- |
| SELF_TABLE / FD07 | PASS for the #298 variant: actual self table, known pipe type/Fstat/CLOEXEC checks, real closes/recapture and subtest cleanup. New independent jailed-status/access readbacks were not present and cannot be backfilled. |
| STDIO_EXEC / FD08 | FAIL with CHILD_LAYOUT_PSEUDO. No passing stdio/exec or complete descriptor profile is inferred. |
| FD3_ADOPT / FD09 | NOT_RUN; first-failure stop prevented entry. |
| WORKER_NO_LEAK / FD10 | NOT_RUN; first-failure stop prevented entry. |
| CONCURRENT_EXEC / FD11 | NOT_RUN; first-failure stop prevented entry. |
| EXTRA_REJECT / FD12 | NOT_RUN; first-failure stop prevented entry. |

The reviewed sequential t.Run control flow establishes the earlier subtest's
scope; no partial success summary is fabricated. Detached tables omit CLOEXEC
and are not atomic histories, path identity or descriptor-ownership authority.

Source review independently identifies two incorrect assumptions. FreeBSD
[pwd_chroot](https://github.com/freebsd/freebsd-src/blob/893c7c99b60dd500a1ad30de667713e2400de15a/sys/kern/kern_descrip.c#L4314)
can initialize pwd_jdir even outside a jail; the exporter emits that field
independently of the calling credential's actual prison state. Its presence
alone is not a jail-status oracle. Separately,
[anonymous-pipe creation](https://github.com/freebsd/freebsd-src/blob/893c7c99b60dd500a1ad30de667713e2400de15a/sys/kern/sys_pipe.c#L502)
initializes both endpoints read/write, contrary to the old one-way access model.
These are source-derived explanations and corrections; this diagnostic does
not identify the actual rejected row or measure native access/prison values.

## Independent cleanup and combined correction batch

All **66 command I/O records** and
**67 owned child waits** joined. Independent checks
confirm actual VM/SSH/readers/writers/timers/Wait completion, no abort, removed
temporary keys/config and refusal at only this attempt's owned SSH endpoint.
Host runtime/signers, actual signed archive/pin/binary/QEMU, runtime archives,
readonly baseline/compressed assets and clean retained HEAD matched. Verification
finished before switching to the correction branch or changing any source input.

Private terminal receipt SHA-256: `2e2132f41a3d9ee5a8f32409fcea29274a55ab61ba6aa0380d6cd1320fb79931`. Raw
tables, descriptor/PID/credential/path inventories, endpoints and keys stay out
of Git. No live or reusable preparation lease remains. The
[original #295 failure](M2-native-fd-observation-2026-10-18.md) and
[earlier packet evidence](M2-native-packet-qualification-2026-10-16.md) preserve
their own exact sources, failed/skipped portions and limitations.

The same review batch proposes [Core #300's corrected exact profile](M2-native-fd-profile-candidate-2026-10-18.md):
the strict four-row chroot pseudo-set with independent actual non-jailed kernel
guards, strict duplex pipe access and independent F_GETFL checks, hostile/cancel/
redaction regressions and new signed/reproduced binary evidence. The changed
candidate is unexecuted until exact maintainer review/merge. No native correction
or broader installed/catalog/runtime qualification is claimed from these bytes.

Full installed controller/Owner/observer/frozen-worker FD/entry/SSH/loader,
ordinary accounts/saved IDs/taint/groups15/16/fork/parent-death/reap, complete
parent/target/process, PostgreSQL/library/socket/SQL/backend-to-OS/ESRCH/server,
two installations/different OIDs and LC/FC/PO/BK/RS/C/M/resource/catalog/schema/
runtime/operator/public/browser/release gates stay open. Measurement chroot is
not LC03 private-account-file absence or LC04 installed entry. AWS comparison
and dedicated AMD64 performance remain deferred. No runtime dependency,
workflow, service, deployment or live system changes here.
