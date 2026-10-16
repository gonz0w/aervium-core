# M2 packet record semantics — observation and replacement review

Scope: Core [#273](https://github.com/gonz0w/aervium-core/issues/273) records the
actual experiment; [#274](https://github.com/gonz0w/aervium-core/issues/274) reviews
a replacement exact test/profile/source/build/pin under #110. Requirements:
M2-STATE-002, M2-UPGRADE-002, M2-OPS-002, M2-BUDGET-001. Authority: admitted
[LC stages](../milestones/M2-bootstrap-control-plane/catalog-installed-fixture-custody-v1.md),
[packet profile](../milestones/M2-bootstrap-control-plane/catalog-native-packet-profile-v1.md)
and [exact plan](../milestones/M2-bootstrap-control-plane/native-packet-measurement-plan-v1.md).
The two failed hypotheses are preserved; changed probes have no native result yet.

## Exact actual attempt

Core [PR #272](https://github.com/gonz0w/aervium-core/pull/272) merged as
`f2633c9cdb2e05bba5a5fbf8272adb984ef0b5e4`. Reviewed SSH-signed head
`765d7824f5e7dfe535ff3ff83fde687cc7595c53` has the same canonical tree; GitHub
verifies the canonical signature. Signed implementation source
`cf558655777461b134520ce1c01b70aeb1b005cc`, fixed pin/actual Git archive and
both reproduced artifacts were authenticated before the fresh disposable run.
The executed binary was 7,915,026 bytes, SHA-256
`22bcd131975bd7dc7bbc5e83de8356d596ffdf0a07d58b5004c37585360b0fbc`.
Execution retained the signed review head for its source ancestry; post-run
custody checks preceded branch changes. A canonical squash alone does not replace
that signed-source/archive/ancestry check.

The [sanitized observation](M2-native-packet-record-observation-2026-10-15.json)
retains the actual one-shot result and private receipt hash. Initial integrity
passed; the fresh audit reported three findings in Python/Expat. A checked plan
removed 18 unused packages. Authenticated pkgbase patch/reboot reached matching
kernel/running/userland 15.1-RELEASE-p5, FreeBSD:15:amd64. Exact runtime archives,
manifests, dependencies/file integrity, library hashes and interpreter residue
checks passed. A fresh final audit reported zero findings across 504 packages.
Both fresh advisory database fetches and the initial findings remain recorded.

All unchanged entry guards passed: exact argv, root UID/eUID, exact unordered
three-variable environment, Dir `/`, exact p5 kernel, complete real/effective/saved
UID/GID/group/untainted profile. All six named subtests were attempted. The reviewed
parent loop runs every case without breaking on a failed subtest; normal terminal
failure output names exactly two failures, with no panic or process timeout.

| Case | Actual observation and its limit |
| --- | --- |
| ABI | Quiet subtest completed without reported failure: socket flags/persistent credentials, repeated bidirectional complete records and independent one-group native cmsg oracle. |
| LIMITS | Quiet subtest completed without reported failure: eight 1024-byte records each direction and terminal ninth send. |
| TRUNCATION | FAIL at the first raw receive predicate (`measurement truncation flags`). Actual count/control/flags/error tuple was not emitted; later 1025-byte endpoint-rejection trial was NOT_RUN. |
| EMPTY_EOF | FAIL at first empty receive predicate (`measurement empty record distinction`). Actual tuple was not emitted; the raw ancillary check, later EOF check and empty endpoint-rejection portions after Fatal were NOT_RUN. |
| RIGHTS | Quiet subtest completed without reported failure: three received canaries were CLOEXEC before marking, each closed once with immediate EBADF; payload rejected. |
| CANCEL | Quiet subtest completed without reported failure: receive method entered, cancellation returned and known local descriptor/watch cleanup joined. No sleeping-kernel-instruction claim. |

The test exited **1**, empty stderr. The exact six-case success summary was absent;
`packet_measurement` is null and aggregate `passed` is false. Four quiet subtest
passes do not qualify the aggregate profile or unrun portions of the failed cases.
Independent actual VM/transport/command/reader/writer/timer/Wait joins, unchanged
source/pin/binary/baseline/runtime/signer/QEMU checks, removed temporary keys/config
and absence of only the owned SSH listener passed before edits. Attempt storage
contains only numbered streams and final receipt; there is no live/reusable lease.
Private inventories/PIDs/transport/key material are not published. Earlier
[entry refusal](M2-native-packet-entry-admission.md) and
[root refusal](M2-native-packet-root-admission.md) remain historical.

## Source diagnosis and replacement probes

Immutable FreeBSD snapshot `893c7c99b60dd500a1ad30de667713e2400de15a`, with file
hashes in the receipt, supplies independent failure conditions consistent with
the old predicates. These are source-derived expectations, not the missing
actual failed tuples or a passing replacement observation.

- [Unix seqpacket implementation](https://github.com/freebsd/freebsd-src/blob/893c7c99b60dd500a1ad30de667713e2400de15a/sys/kern/uipc_usrreq.c)
  shares stream send/receive, omits PR_ATOMIC, retains a short-read tail and derives
  EOR from the final data mbuf. It does not set MSG_TRUNC on that short-read path.
- [Data mbuf construction](https://github.com/freebsd/freebsd-src/blob/893c7c99b60dd500a1ad30de667713e2400de15a/sys/kern/uipc_mbuf.c)
  returns an empty chain for zero data/leading space. Persistent credentials can
  still enqueue control; no data mbuf supplies an empty-record EOR marker.

The revised TRUNCATION probe expects a 1025-byte non-EOR prefix with independently
validated credentials, then one retained byte with EOR and no ancillary. This
second raw read measures retention only; the production endpoint never drains or
reassembles a rejected record. It then checks rejection of a complete 1025-byte
record, and on a second pair, a one-byte send deliberately missing EOR. Another
receive must remain failed. EMPTY_EOF expects zero payload plus credentials and
normalized flags 0, then zero payload/control/flags after write-half shutdown.
A second pair's endpoint must reject the control-only message as an error distinct
from EOF and remain failed. Any differing tuple remains a terminal profile failure.

Production Go sources, socket type, endpoint accepted input, identity/flags/size
checks, ancillary-rights cleanup and EOF rule remain unchanged. Independent host
fixtures add incomplete, oversized-prefix and control-only observations, each
followed by a queued tail. They confirm rejection distinct from EOF, no accepted
counters/readEOF, no second provider read, closed transport and sticky failed
send/close. Synthetic fixtures do not supply native tuple authority.

Changed raw-probe failures print only n/control counts, normalized flags and error
presence. They print no payload/control bytes, PID/FD/credential fields or provider
error strings. Original six case names, <=two simultaneous pairs, bounded payloads,
three rights canaries and five-second pair/20-second test/30-second command/BU
limits remain. All current source/audit/cleanup checks remain; no retry or new
probe runs while preparing this review. Four earlier passes are retained under
their exact old candidate, without transferring full qualification to the new one.

The [replacement build receipt](M2-native-packet-record-candidate-2026-10-15.json)
records signed source `c5b1ad3762fde7efef3889576feec2932497c920`, two identical fresh-cache
full manifests and **7,925,033-byte** binaries, SHA-256
`854e8672ecfddfcf2275473036c76381c928e3d6a1d2a2be7b5d6c0a079d452e`. All 80 selected inputs and the new generated test main
are bound; all 15,657 installed Go files match the authenticated archive before
and after each build. Only the two Go test files, source profile and exact plan
change among bound sources. Actual signed source/archive/ancestry/fixed-pin/binary
validation and historical-pin refusal pass. Focused packet/gate race checks,
FreeBSD vet/Staticcheck and all 110 foundation tests/lint/repository/scanner checks
pass. A first foundation run failed on prose flagged as a credential pattern;
wording was corrected without scanner/allowlist changes and the failure is retained
in the receipt. Required exact-head CI is linked separately in the PR. Maintainer
review/merge of this exact replacement precedes any fresh native execution.

## Installed entry and remaining gates

The fixed base chroot measurement launcher can perform named account/group lookup
before numeric fallback. Its root entry result is not proof of LC03's prohibition
on indirect root libc/private-account-file access, or of LC04's separate restricted
collection SSH/installed source chain. Do not copy this launcher into installed
collector authority or treat it as an account-file absence observation.

No installed controller/Owner/observer, FD3/cross-process/group 15/16/foreign fork/
parent/reap/concurrent exec, actual PG/source/library/target/SQL/observer absence,
two-install complete LC/FC/PO/BK/RS/C/M/resource, schema/runtime/operator/public/
browser/release gate closes here. AWS comparison and dedicated AMD64 performance
remain deferred. This batch adds no runtime dependency, workflow, service,
deployment, database or live-system change. GitHub retains live task status.
