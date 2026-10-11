# M2 native identity-owner credential admission

Tracks [Core #179](https://github.com/gonz0w/aervium-core/issues/179), a bounded
slice of [identity acceptance #106](https://github.com/gonz0w/aervium-core/issues/106).
The [approved owner refinement](../milestones/M2-bootstrap-control-plane/live-identity-owner-v1.md)
and [local identity contract](../milestones/M2-bootstrap-control-plane/local-identity-contract-v1.md)
require M2-ID-003 initial credential rejection before helper execution, with
M2-ID-004 / M2-OPS-001/002 lifetime cleanup. Tests and evidence change;
production capture, owner, sources and helper executor stay unchanged.

The marker-guarded disposable root parent launches fifteen separate credential
workers for each fixed role. Every worker first captures and asserts actual
kernel real/effective/saved UID/GID triplets, normalized groups and `issetugid`.
The private owner performs its own independent capture and source admission;
the fixture supplies no credentials to production. Worker diagnostics stay fixed
and redacted. Go's COMPAT14 group-vector convention is preserved explicitly.

| Case | Kernel fixture and required owner behavior |
| --- | --- |
| Positive | Untainted role UID/private GID and exact operator/socket groups; all eighteen installed queries, retained revalidation and copied/repeated close |
| Wrong UID | All UIDs are fixture PostgreSQL UID 41003; reject before owner/source acquisition |
| Root | All UIDs are zero; reject before owner/source acquisition |
| Wrong/root GID | All GIDs are 41203 or zero with correct role UIDs and no taint; acquire sources, reject installed-policy mismatch before helper |
| Missing/extra/root group | Untainted matching role triplets, but missing operator, added PostgreSQL-private or added root group; reject policy before helper |
| Real/effective/saved UID or GID | Disposable root child sets one triplet entry to fixture PostgreSQL UID/private GID and drops privilege; assert exact triplets and kernel taint, reject before owner/source acquisition |
| Tainted matching triplets | Disposable root child drops to all matching role UID/GID triplets; assert exact groups and actual taint, reject before owner/source acquisition |

Runtime privilege-changing syscalls are confined to fresh child tests. Triplet
mismatch cases also set taint, so these qualify actual combined bad-credential
rejection without isolating the UID/GID detection predicate. Untainted wrong
UID/GID/group cases separately exercise those initial policy failures. This
matrix does not test owner admission through a real set-ID executable.

The two positive workers confirm 36 actual installed getent children reap. All
28 negative workers return no owner, no observations and zero helpers. Eighteen
negative workers must acquire no owner state or descriptors; ten policy failures
must acquire sources and then confirm every descriptor EBADF, closed lifetime,
completed cancellation hook and no pending child/shutdown root. Positive workers
also confirm all descriptors close. Copied terminal owners and sources reject
revalidation, inventory and retry; repeated close stays harmless. Caller context
remains active through ordinary rejection, so cancellation cannot mask the fault.

The [candidate receipt](M2-native-owner-credentials-receipt-2026-10-11.json) binds
all 65 source/pin files, actual Go 1.27.2 metadata, a byte-identical independent
native rebuild/transfer and fresh patched FreeBSD 15.1-RELEASE-p4 runtime/package
provenance. The matrix has 33 named passes and 30 reaped workers (28 non-root,
two root rejection workers). Owner regressions add 17 named passes and sixteen
workers, 144 actual helper reaps and two synthetic initially uncertain children
that are fixture-drained. Overall: 50 named passes, 46 reaped workers and 180
actual installed helper reaps. The existing 64-FD limit applies. Relevant host
race checks pass 380 named tests with the standalone helper-child skip; required
host/FreeBSD analysis and final foundation/lint/68 regressions/secret checks pass.
The initial draft foundation attempt hit two link-check test failures while the
receipt had not yet been generated; its failed log is retained separately from
the final packaged checks. No native failed attempt is omitted.

Original registries restore byte-exactly; installed helper/runtime and package
inventory hashes remain unchanged. Fixture workers, private directories, binary,
package cache and temporary helper fixtures are removed. QEMU stops and reaps,
the loopback listener closes, ephemeral keys are deleted and baseline checksum
stays unchanged. Current primary errata IDs match the prior 31 reviewed IDs;
dated source/license/advisory dispositions are reused only after fresh installed
bytes/manifests match. Earlier failures/skips and source/package correspondence
limits remain historical. No source-to-installed-binary reproducibility claim.

Direct child exits do not aggregate coverage: no native owner coverage, race,
performance or availability claim. Earlier source/ancestor/cancellation matrices
retain their exact receipts; unchanged production and historical test inputs do
not require rerunning them here. Later credential mutations, stale/truncated
observations, complete helper failures, active-child/deadline/concurrent completion,
independent ACL/filesystem/ancestor-edge and source-constructor faults remain under
#106. [Core #107](https://github.com/gonz0w/aervium-core/issues/107) stays blocked
by full #106 acceptance; #105 and target/lock/schema/database/runtime/release gates
stay open. AWS comparison and measured AMD64 performance remain deferred.
No API, format, dependency, workflow, installer or live-system change. Rollback
removes these tests and dated evidence; historical receipts remain unchanged.
