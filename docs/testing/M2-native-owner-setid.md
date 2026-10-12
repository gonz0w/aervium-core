# M2 native owner real set-ID executable admission

This bounded M2-ID-003/004 / M2-KEY-002 / M2-OPS-001/002 outcome is tracked in
[Core #197](https://github.com/gonz0w/aervium-core/issues/197), under the open
[native identity gate #106](https://github.com/gonz0w/aervium-core/issues/106).
Authority is the [admitted identity contract](../milestones/M2-bootstrap-control-plane/local-identity-contract-v1.md),
[approved private owner refinement](../milestones/M2-bootstrap-control-plane/live-identity-owner-v1.md)
and [Test Design](../milestones/M2-bootstrap-control-plane/TDD.md). Approval permits
bounded tests of existing behavior; no credential-changing product code is added.

## Boundary and observable cases

`TestNativeIdentityOwnerSetID` requires the exact disposable installed-helper
fixture marker and a root parent. It creates six separate, single-link executable
copies of the current native test binary in the fixed fixture directory, one
ordinary, setuid and setgid case per writer/migrator role. It verifies byte identity,
SHA-256, regular-file size, role UID/GID ownership and exact 0555/04555/02555
profiles after writes, chown, chmod, sync and close. No production binary, account
registry, host credential or live service is changed by this test.

Root launches each fresh worker with fixed numeric non-root credentials and exactly
`LC_ALL=C`, working directory `/`, no inherited descriptors and bounded pipes.
The kernel performs any set-ID transition during actual execution of the copied
binary. The worker never calls setuid/setgid/setgroups or repairs credentials.
`CaptureCredentials` must confirm the complete real/effective/saved UID/GID
triplets, normalized primary/supplementary group set and `issetugid` before the
owner is tested. These are observations, not supplied admission credentials.

- Ordinary copies start with all three role UIDs, all three private primary GIDs,
  exact operator/socket groups and no taint. Each admits the actual fixed sources
  and eighteen installed `/usr/bin/getent` queries. Existing positive-cycle
  assertions verify all 38 guards, copied retained guard 39, one source release
  after every successful child Wait, all sixteen FDs closed, lifetime/cancel-hook
  completion, terminal copied owner/source behavior and no shutdown root. No
  additional executable or credential transition occurs in this control worker.
- Setuid copies start with real UID 41003 and effective/saved role UID. All GIDs
  and groups remain the role's ordinary profile. Kernel taint must be true.
- Setgid copies start with the ordinary role UID triplet, real GID 41203 and
  effective/saved private role GID. Exact normalized groups and kernel taint must
  match the specified exec-established profile.

Each negative invokes its fixed role constructor and instrumented private admission
twice. Every call returns nil with the ordinary fixed rejection before any owner
barrier, source/plan/executor/helper admission or shutdown root. The original caller
remains active. The whole 0–63 FD mask stays equal to the post-capture/config/context
baseline through two garbage collections. No partially acquired owner needs closing.
This qualifies early rejection; it is not a child-cleanup or source-release fault.

The parent confirms each worker reaped, suppresses all child output, removes its
executable immediately afterward and verifies absence. Registered cleanup handles
early failures; the qualification teardown separately verifies no executable
fixtures remain and destroys the disposable snapshot after registry restoration.
Worker exit occurs only after the ordinary control's source/lifetime assertions or
the negative's rejection/FD assertions; exit is not a resource-cleanup substitute.

## Candidate and verification

The [candidate receipt](M2-native-owner-setid-receipt-2026-10-11.json) binds 74
compiled source/tool pin inputs, independently byte-identical FreeBSD/amd64
CGO-disabled coverage builds and verified transfer. Fresh patched FreeBSD
15.1-RELEASE-p4 kernel/runtime/package provenance and the official
[errata index](https://www.freebsd.org/releases/15.1R/errata/) are checked.
Dated source/license/advisory dispositions apply only after fresh identical
installed bytes and selected package manifests. No fresh advisory-text disposition
or independent source-to-installed-binary reproducibility is claimed.

The matrix qualifies nine named passes across six reaped native workers: two
ordinary controls and four exec-established set-ID negatives. Ordinary controls
reap 36 installed helpers and confirm two ordinary owner releases. The negatives
perform sixteen early rejected calls with zero owner barriers/helpers. Selected
owner regressions add seventeen names, sixteen workers, 144 installed helper
reaps and two initially uncertain synthetic children later drained: 26 names and
22 workers total. That regression's older fixture-only manual source close remains
its historical limitation and supplies no new process-uncertainty acceptance.

Focused host custody/localidentity race verification, required host/FreeBSD analysis
and final foundation/lint/68 tooling regressions/redacted secrets accompany the
receipt. The standalone host synthetic child is skipped; native child entrypoints
are compiled and executed through the matrix rather than selected as standalone
tests. Direct worker exits do not aggregate native coverage or qualify a native
race detector. Required full custody-risk PR CI binds the final signed head in GitHub.

Every guest job and fixture/worker/helper/PostgreSQL/executable/binary/cache teardown
must pass before the receipt is accepted. QEMU, its loopback SSH listener and ephemeral
keys are removed and the original baseline checksum is unchanged. Earlier candidate
failures/skips remain in their own historical receipts; their successful matrices
are not rerun or requalified by this selected outcome.

## Remaining scope

Set-ID execution deliberately combines taint and a UID/GID triplet disagreement;
no independent predicate claim follows. Later credential changes, alternative
set-ID profiles, arbitrary schedules, independent ACL/FS/ancestor-edge changes,
failed partial-source release/internal acquisition races, exact cap boundaries and
unconfirmed process failures remain open. Full #106/#107/#105 acceptance and held
configuration/key/target/lock/database/runtime authority remain separate. No public
API, persistent format, dependency or workflow change. AWS comparison and dedicated
AMD64 measured performance remain deferred.
