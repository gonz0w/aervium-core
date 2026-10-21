# M2 offline installer binding comparison

Authority: [fixed binding v1](../milestones/M2-bootstrap-control-plane/installer-binding-v1.md),
[operator contract](../milestones/M2-bootstrap-control-plane/operator-contract-v1.md)
and [Test Design](../milestones/M2-bootstrap-control-plane/operator-test-design-v1.md).
Refs [Core #111](https://github.com/gonz0w/aervium-core/issues/111).

This batch derives the fixed Unix/root-to-existing-postgres plan and compares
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
