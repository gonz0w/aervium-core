# M2 offline installer binding and authentication sources

Authority: [fixed binding v1](../milestones/M2-bootstrap-control-plane/installer-binding-v1.md),
[operator contract](../milestones/M2-bootstrap-control-plane/operator-contract-v1.md)
and [Test Design](../milestones/M2-bootstrap-control-plane/operator-test-design-v1.md).
Refs [Core #111](https://github.com/gonz0w/aervium-core/issues/111).

The public components derive the fixed Unix/root-to-existing-postgres plan and compare
independent expected/native/SQL metadata without file/socket/database/helper
operations. No result is an installed binding, owner or permission to provision.
Runtime grants, SQL, native inventories and fixture adapters retain exact bytes.

`CheckAuthenticationSources` additionally derives whole-source digests and
physical selected-record positions from supplied bytes, checks the documented
bounded literal grammar and compares with independent expected provenance. It
does not establish the origin/custody of those bytes or loaded server policy.

| Focused test | Portable coverage |
| --- | --- |
| TestFixedRouteAndLiteralHBADatabase | Independent literal route/files/map, quoted HBA keyword database names; detached route/config edits cannot retarget original plan |
| TestMissingConfigAndInheritedRoutingRefuse | Nil/zero config/plan and case-sensitive PG routing refusal; no role/DSN/password option |
| TestRootAndIndependentProvenanceRefusals | Literal positive metadata; missing/mismatched admin/owner/method/targets/source/order/process/cluster; PID reuse, SQL-only proof refusal, invalid nodes/hash/links and foreign plan |
| TestOriginalRootCredentialsRemainExact | Both entry and later real/effective/saved UID/GID, taint, changed/missing/unordered/duplicate/oversized/invalid groups refuse |
| TestMetadataFormattingDoesNotDiscloseBinding | Fixed formatting for plan, route and native/auth/process/SQL observations; private paths and identity sentinels absent |
| TestDerivedAuthenticationPathsRespectNativeLimit | Exact inclusive 1,023-byte derived auth path; valid longer PGDATA cannot yield unusable paths |
| TestProvenanceNodesRemainPairwiseDistinct | All ten source-node pairs refuse alias identities even when both supplied sides agree |
| TestAuthenticationSourcesBindCompleteBytesAndPositions | Literal runtime/other maps, complete-byte hashes including comment-only changes, exact positions/provenance, unchanged caller buffers and composition with native/SQL comparison |
| TestAuthenticationSourceSyntaxRefusals | Shadowing/duplicate/broader rules and maps; includes, continuations even in comments, expansions, unsupported methods/options/encoding before and after selected records |
| TestAuthenticationCanonicalSelectedRecordsAndKeywordLiterals | Canonical selected bytes, quoted keyword databases and noncanonical/missing-LF refusal |
| TestAuthenticationSourceInclusiveBounds | Each source's inclusive 64-KiB/4,096-line limits; missing source/final LF and overflows |

The private acquisition component adds fixed source/credential collection and
retention without an operator caller. Synthetic operations exercise actual holder
ordering and invoke the existing whole-file verifier; they do not use installed
files, live accounts, real authentication or PostgreSQL. Native construction
refuses unsupported hosts. FreeBSD source is cross-compiled and analyzed, never
executed as part of this batch. Its Go ACL layout check is not an installed-header
or kernel-ABI observation.

| Acquisition test | Independent observations |
| --- | --- |
| TestAuthenticationAcquisitionReadsAndRetainsFixedSources | Both exact sources checked; copied holders share terminal state, redaction, one original close and joined stopped hook |
| TestAuthenticationAcquisitionRejectsBeforeOpening | Missing/canceled/unbounded context, plan/provenance/root/group/taint and missing operation refusal before source opens |
| TestAuthenticationAcquisitionSourceAndCredentialDriftIsTerminal | Directory/file/alias/size/guard and same-inode content changes, first source changing during second read, later UID/GID/group/taint/capture errors and no revival |
| TestAuthenticationAcquisitionBoundedReadRefusals | Invalid/zero-progress/short/error/trailing reads, exact inclusive 64-KiB input, complete size binding and valid short-read assembly |
| TestAuthenticationAcquisitionPartialOpenAndCleanupUncertainty | First/second partial acquisitions, missing source, callback join, retained uncertain close and refusal of another acquisition; original close is never retried |
| TestAuthenticationAcquisitionCancelJoinsLatePartialOpen | Pending original opener retained through cancellation; late source closes once and second source never opens |
| TestAuthenticationAcquisitionCredentialChangeDuringOpenRefuses | Opening cannot substitute for the original credential observation; late changes refuse and clean up |
| TestAuthenticationAcquisitionCancelJoinsBlockedReadBeforeRelease | Cancellation/overlapping operation refusal, retained blocked reader, late-result suppression and releases only after original read returns |
| TestAuthenticationAcquisitionConcurrentRepeatedCloseJoins | Concurrent copied close calls join a pending original close and one hook without duplicate releases or deadlock |
| TestAuthenticationAcquisitionIdleCancellationCleansWithoutCaller | Original context hook closes both sources and removes the joined root without another holder operation |
| TestAuthenticationAcquisitionOwnsOriginalPlanSelection | Replacing the caller Plan during the first open or after acquisition cannot retarget the second source or invalidate checks of the original source |
| TestAuthenticationSourceFilesystemAndACLRefusals | Literal UFS/ZFS flags, remote/union/unsupported modes, exact ALLOW representation and private/ancestor rights; no claim of native ACL retrieval |
| TestAuthenticationSourceFixedACLLayout | Fixed Go 4,088-byte layout and entry offsets, also compiled for FreeBSD; native installed C comparison remains unrun |
| TestAuthenticationAcquisitionUnsupportedHostHasNoFallback | Unsupported fixed constructor cannot acquire sources |
| TestAuthenticationNativeEntryRejectsInvalidInputs | FreeBSD-only invalid-input entry compiled, not executed in this source delivery |
| TestAuthenticationNativeNodeDoesNotTruncateLinks | FreeBSD-only synthetic native Stat_t range regression compiled, not executed in this source delivery |

Draft scanner/review found an unbounded native link-count conversion; its
FreeBSD-only synthetic regression refuses unrepresentable values. A subsequent
replacement regression reproduced both borrowed-Plan defects before the holder
owned its selection. Failed logs remain local evidence; these are source
corrections, not native results.

Cancellation can revoke a result while a native syscall remains blocked; it is
not an interruption or cleanup guarantee. A process-local root retains pending
work and uncertain cleanup. The synthetic uncertainty test alone removes its
fake root/reset state after asserting refusal, so other tests remain isolated;
no production reset exists. There is no source-byte/handle or reusable success
value exposed to an installer or database caller.

Independent review found the initial derived-path overflow and incomplete alias
pair checks. Added regressions reproduced both defects before correction; the
red log remains local evidence. These are metadata-component corrections, not a
claim of executed native path or inode attacks.

Focused ordinary/race suites cover installerbinding, localidentity, durableconfig
and keycustody. Run repository foundation/lint/test/secret checks and existing
conservative full source CI at the final candidate. Existing native-only tests
retain host platform skips; no skip is native qualification. New tests have no
native fixture dependency.

OP-N01/02/07 actual root entry, peer login, effective HBA order/includes, server/
storage/source custody, original locks, adapter limits and cancellation/cleanup
remain unrun here. Remaining OP-N families, complete native catalog, compatibility,
live/browser/resource and release gates remain open. No live auth/security change,
real account/credential, native execution, deployment or persistent access change.
