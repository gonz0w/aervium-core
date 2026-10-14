# M2 private catalog packet component evidence

Review scope: [Core #247](https://github.com/gonz0w/aervium-core/issues/247),
parent schema gate #110; [source profile](../milestones/M2-bootstrap-control-plane/catalog-native-packet-profile-v1.md),
admitted FC/PO/BK design. M2-STATE-002, M2-UPGRADE-002, M2-OPS-002, M2-BUDGET-001.

This batch implements a private packet security boundary, not an installed native
controller/Owner/observer or native launch admission. Host fixtures exercise
independent FreeBSD-layout byte producers and local lifetime ownership. Native
code is cross-compiled and scanned; no FreeBSD packet/kernel/FD test is executed.
[Dated receipt](M2-catalog-native-packets-2026-10-14.json) binds signed implementation
`e4d7005c4e678901b325d8399415e85f592b3885`. The [source-edge correction receipt](M2-catalog-native-packets-source-edges-2026-10-14.json)
binds final signed implementation `9684fcec878cec41f726c0e215258cf3fe1a3e5d` with 19 focused families,
complete component/race, corrected foundation (99 tooling tests), repository and
native static/vulnerability/cross checks passing. Five immutable FreeBSD and
sixteen Go source/compiler/formatter artifacts are verified. The original
passing subsets/log/artifact hashes remain intact; initial adapter assumptions
are superseded before any native execution. Final overlays change documentation
and evidence only; exact-head CI is linked from the PR.
The frozen worker, driver modules, SQL, native baseline and historical receipts
remain unchanged. No runtime dependency, public API, Actions or service is added.

## Behavior and observable scope

- Fixed-size ancillary decoder validates exactly one complete SCM_CREDS2 body,
  rejects malformed/duplicate/foreign records, and visits identifiable rights
  records after earlier failure. It uses the source-derived amd64 layout rather
  than the host's cmsghdr parser. Unknown descriptor accounting remains held.
- Endpoint receive/send accounts <=1024 bytes, <=eight records and <=8192 lifetime
  bytes per direction. One-over, empty/truncated/extra/foreign records, send
  partial/error and out-of-phase local half-close attempts fail permanently.
- Cancellation independently closes owned I/O; actual reader/writer/provider and
  original/shorter/operation watches must return/join before local release.
  Earlier Query deadlines survive operation return. Blocked or uncertain close
  remains rooted through GC; late joins do not revive a failed attempt.
- Both-direction seven-packet admit/opened/five permit grants/joined/observed
  traffic crosses endpoint limits and the real admitted phase machine. Credential
  records, socket flags, source/process route and half-close results are synthetic.
- Actual host pipe FDs fed through independent ancillary bytes are closed once on
  rejection. This proves that selected local cleanup callback closes its owned
  descriptors; it is not kernel SCM_RIGHTS reception or native FD leak evidence.
- FreeBSD-only source creates fixed atomic-flag socketpairs, reads back persistent
  credentials, retains originals/duplicates independently, and uses explicit
  CLOEXEC recvmsg/single-record sendmsg through poll-aware owned descriptors.
  Cross-build/static checks validate selected source, not actual syscall behavior.

The profile table covers source ABI/constants and budgets with independent
exact/one-over/group/ancillary/cleanup/deadline tests. FC01/02/03/05/06/07/13/14
receive selected byte/host subsets only. Complete cases remain open, as do native
resource/credential/FD/EOF, installed source/helper/observer, two catalog installs,
PO/BK/RS/C/M, runtime/startup/operator/public/browser/performance/release acceptance.

## Validation and preserved failures

The initial 18 focused packet families, the complete catalogprocess component suite and packet
race checks pass. FreeBSD/amd64 vet/staticcheck/gosec/govulncheck and test
cross-compilation pass; the test binary is recorded solely as a cross artifact.
Required repository-wide Go static/security/vulnerability checks pass.
The prior foundation run passes all 99 tooling tests, lint/links/pins/secrets;
final signed precommit content/secrets checks and required CI check the final tree.
Four immutable FreeBSD sources and fourteen Go source/compiler/formatter artifacts
match the verified archive/previous source receipt. 34 protected source/query/
module/builder/native-inventory paths are byte-identical to the merged base.

The validation lane consists of focused packet and complete catalogprocess tests,
packet race tests,
FreeBSD/amd64 vet/staticcheck/gosec/govulncheck and test cross-compilation. Existing
`go-checks.sh` now includes this FreeBSD-only package in its native static lane;
no suppression or selector waiver. Run required foundation/lint/tests/secrets and
allow the unchanged conservative selector to choose final candidate CI.

Initial diagnostics found unused native source without selected tests, a checked
FD signed conversion, two test-only static issues and one missing mutex field
while adding retained deadline watches. Preserve failed logs/status in the dated
receipt; corrected passing checks do not turn them into passing candidates.
Source review corrected a draft assumption that FreeBSD ReadMsgUnix requested
atomic CLOEXEC. No native command was run under that assumption. A final source check also found
FreeBSD preserves the requested CLOEXEC bit in returned flags, and Go may return
-1 for would-block. The initial review candidate is retained; the same PR adds
strict known-bit normalization and no-progress poll regressions before final
qualification. No native command used either draft adapter.

## Next work and limits

Merge admits only this reviewed implementation/source profile. Build and review
installed controller/Owner/observer binaries with actual retained source/identity/
FD/target and fd-3 handling, then separately measure the native profile before
fixture/catalog use. Expected identity metadata, a kernel source snapshot,
cross-compilation or a nil local close supplies none of that admission.
Historical package/Go/Python failures/skips remain unchanged; #76 remains open.
AWS and dedicated native AMD64 performance remain deferred. GitHub owns live
status/priority/dependencies; Git owns authoritative designs/tests/evidence.

## Root handoff integration correction

[Root process integration](M2-catalog-root-processes.md), Core #255, records each original close attempt before invoking it, retaining error/reference/uncertainty without teardown retry. This prevents a second close after an uncertain outcome or descriptor reuse. The private native pair changes; portable scheduling tests and cross builds are separate from its still-planned actual native lane. Earlier receipts retain their exact sources and results.
