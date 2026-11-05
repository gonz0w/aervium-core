# M1 readiness review — 2026-10-07

**October 8 native follow-up:** the [local checkpoint status](M1-local-native-status-2026-10-08.md)
verifies FreeBSD completely at merged Core `ecfa828` / Conformance `1f4563f` with
reviewed Smithy v1.28.2. OpenBSD failed in the SDK phase without a usable command
receipt; its cause remains unclassified. The safe diagnostics correction awaits
maintainer review before a bounded follow-up. Older records below retain their
actual sources. Final candidate client/fuzz/artifact and deferred AWS/performance
acceptance remain open.

**Subsequent progress:** this review's source baseline and gap analysis remain
historical. Maintainer-merged [Conformance #99](https://github.com/gonz0w/bsdcloud-conformance/pull/99)
closes the raw GET/POST coverage gap below for all 23 operations. The
[clean merged CLI/SDK refresh](client-workflows.md#verified-clean-merged-refresh--2026-10-07)
now passes 63 workflow checks, 28 isolation controls and four real expirations
at reviewed Core `e1513f6c12e1b088d73356e7aba3f33f72770eda` / Conformance
`c14d23e2d969629de3b5ec45d4ec3962af78a013`. Current-pair BSD qualification,
final fuzz/artifact review and the deferred reference/performance gates remain
open; the refresh does not declare M1/C1/C2 acceptance.

All 23 scoped IAM/STS operations are implemented with official SDK positive and
negative assertions. Both CLI/SDK workflows now have reviewed local execution
evidence. M1 remains a C0 developer snapshot: the approved T4 raw GET/POST
inventory is incomplete, final qualification is pending, and AWS reference and
dedicated AMD64 performance remain deferred. This review selects the next local
coverage work; it does not select or qualify a final release candidate.

## Source and evidence boundaries

Reviewed source baseline:

- Core `34a0f0635980f5dd1a2b07cf21cf7cf5d189d3fc`, including rejected-session
  allocation regressions from [Core #53](https://github.com/gonz0w/bsdcloud-core/pull/53).
- Conformance `e60e638f3b4a616c8de5676ae1673e7a31af375f`, including the
  [merged client workflows](https://github.com/gonz0w/bsdcloud-conformance/pull/96).
- Approved [operation scope](https://github.com/gonz0w/bsdcloud-core/blob/34a0f0635980f5dd1a2b07cf21cf7cf5d189d3fc/docs/milestones/M1-compatibility-identity/operation-scope.md),
  [PRD](https://github.com/gonz0w/bsdcloud-core/blob/34a0f0635980f5dd1a2b07cf21cf7cf5d189d3fc/docs/milestones/M1-compatibility-identity/PRD.md)
  and [TDD](https://github.com/gonz0w/bsdcloud-core/blob/34a0f0635980f5dd1a2b07cf21cf7cf5d189d3fc/docs/milestones/M1-compatibility-identity/TDD.md)
  adopted by Core #4. No design or acceptance criterion is changed here.

The [CLI/SDK receipt](client-workflows-evidence-2026-10-07.json) pins Core at the
baseline above and Conformance implementation `47ff9417c30c22e4f806d67f59a6d16df17c14d7`:
63 workflow checks, 28 isolation controls, four real 900-second expirations and
public cleanup pass. The [runbook](client-workflows.md#verified-local-result--2026-10-07)
explains the SDK binary's precommit VCS marker and exact source/lock hashes.
The merge is reviewed; it does not relabel that binary as a clean final-candidate
build. Pinned clients are CLI 2.37.7 and Go SDK root 1.47.1 / IAM 1.64.1 /
STS 1.51.1 / Smithy 1.28.1, with official static provider credentials 1.20.6.

The latest [native checkpoint](native-bsd.md#verified-policy-pagination-refresh--2026-10-05)
uses Core `9b5107ae0b720be6ab0f8667676220c711493b22` and Conformance
`39018882f5aeb9f930d7d08d739784d00a42f57c`: 788 client/operator cases pass per OS.
It predates the later input helpers and client workflows. The latest
[eleven-target extended fuzz checkpoint](https://github.com/gonz0w/bsdcloud-core/blob/665e5ba7b1e245acb0726f2f3ad7fc5213d377fa/docs/testing/M1-release-fuzz-evidence-2026-10-04.md)
uses Core `092dba2335546c77ce75a62ce6f4d1b39938e369` and Conformance
`8cc2213896d5d96a7db543d47d3634712491eae9`. Neither historical result qualifies
the newer source baseline. Local PR CI is separate from either release gate.

## Operation and field reconciliation

Every row below has the positive/negative cases and stable IDs recorded in the
[operation inventory](M1-operation-traceability.md#all-23-operations). Required
inputs have 29 operation/field pairs and 58 omitted/empty wire negatives across
17 operations. The [field predicates](sdk-field-contract.md),
[session result predicates](session-result-contract.md), independent
[success envelopes](query-success-contract.md) and [error envelopes](query-error-contract.md)
map the result values, defaults, empty results, namespaces and request IDs.
These are source assertions plus their individually recorded executions; they
are not a new execution report or normalized AWS observations.

Result shorthand preserves the complete approved fields: **User** is Path,
UserName, UserId, Arn, CreateDate; **Role** adds RoleName/RoleId, trust document,
MaxSessionDuration and optional Description in place of the user name/ID.
**Key** is UserName, AccessKeyId, Status, CreateDate plus SecretAccessKey only on
creation. **Page** includes the indicated members, IsTruncated and conditional
Marker. **Empty** forbids ActionResult and requires response metadata.

| Operation | Supported inputs | Result / source contracts for input dimensions |
| --- | --- | --- |
| CreateUser | UserName, Path | User; [required name](required-user-key-input-contract.md), [creation/path](user-create-path-boundary-contract.md) |
| GetUser | optional UserName | User; [optional target](optional-user-key-target-contract.md), [existing-name bounds](existing-user-name-boundary-contract.md), [session target](session-key-target-contract.md) |
| ListUsers | PathPrefix, Marker, MaxItems | User page; [pagination](user-pagination-contract.md), [path/prefix bounds](user-create-path-boundary-contract.md), [fixture isolation](fixture-isolation.md) |
| DeleteUser | UserName | Empty; [required name](required-user-key-input-contract.md), [existing-name bounds](existing-user-name-boundary-contract.md), [rejected state](rejected-mutation-state.md) |
| CreateAccessKey | optional UserName | Key with secret; [optional target](optional-user-key-target-contract.md), [session target](session-key-target-contract.md), [name bounds](existing-user-name-boundary-contract.md) |
| ListAccessKeys | optional UserName, Marker, MaxItems | Key metadata page, no secret; [pagination/empty pages](key-pagination-contract.md), [optional target](optional-user-key-target-contract.md), [session target](session-key-target-contract.md), [live mutations](key-mutation-contract.md) |
| UpdateAccessKey | optional UserName, AccessKeyId, Status | Empty; [required inputs](required-user-key-input-contract.md), [key/status bounds](access-key-input-boundary-contract.md), [optional target](optional-user-key-target-contract.md), [session target](session-key-target-contract.md) |
| DeleteAccessKey | optional UserName, AccessKeyId | Empty; [required ID](required-user-key-input-contract.md), [key bounds](access-key-input-boundary-contract.md), [optional target](optional-user-key-target-contract.md), [session target](session-key-target-contract.md) |
| PutUserPolicy | UserName, PolicyName, PolicyDocument | Empty; [required inputs](required-user-policy-input-contract.md), [name bounds](user-policy-name-boundary-contract.md), [document bounds](user-policy-document-input-contract.md), [grammar](user-policy-grammar-contract.md), [aggregate quota](user-policy-quota-contract.md), [count quota](user-policy-count-contract.md) |
| GetUserPolicy | UserName, PolicyName | UserName/PolicyName and exactly decoded submitted document; [required inputs](required-user-policy-input-contract.md), [name bounds](user-policy-name-boundary-contract.md) |
| ListUserPolicies | UserName, Marker, MaxItems | Policy-name page; [required target](required-user-policy-input-contract.md), [name bounds](existing-user-name-boundary-contract.md), [pagination](user-policy-pagination-contract.md), [live mutations](user-policy-mutation-contract.md) |
| DeleteUserPolicy | UserName, PolicyName | Empty; [required inputs](required-user-policy-input-contract.md), [name bounds](user-policy-name-boundary-contract.md) |
| CreateRole | RoleName, AssumeRolePolicyDocument, Path, Description, MaxSessionDuration | Role; [required inputs](required-role-input-contract.md), [defaults/description/duration](role-input-boundary-contract.md), [creation/path](role-create-path-boundary-contract.md), [trust document](create-role-trust-document-contract.md), [trust grammar](create-trust-grammar-contract.md), [trust quota](create-trust-quota-contract.md) |
| GetRole | RoleName | Role; [required name](required-role-input-contract.md), [reference-name bounds](role-name-reference-boundary-contract.md) |
| ListRoles | PathPrefix, Marker, MaxItems | Role page; [pagination](role-pagination-contract.md), [path/prefix bounds](role-create-path-boundary-contract.md), [fixture isolation](fixture-isolation.md) |
| DeleteRole | RoleName | Empty; [required name](required-role-input-contract.md), [reference-name bounds](role-name-reference-boundary-contract.md), [session invalidation](session-result-contract.md) |
| UpdateAssumeRolePolicy | RoleName, PolicyDocument | Empty; [required inputs](required-role-input-contract.md), [name bounds](role-name-reference-boundary-contract.md), [document bounds](update-trust-document-contract.md), [grammar](update-trust-grammar-contract.md), [quota](update-trust-quota-contract.md) |
| PutRolePolicy | RoleName, PolicyName, PolicyDocument | Empty; [required inputs](required-role-policy-input-contract.md), [name bounds](role-policy-name-boundary-contract.md), [document bounds](role-policy-document-input-contract.md), [grammar](role-policy-grammar-contract.md), [aggregate quota](role-policy-quota-contract.md), [count quota](role-policy-count-contract.md) |
| GetRolePolicy | RoleName, PolicyName | RoleName/PolicyName and exactly decoded submitted document; [required inputs](required-role-policy-input-contract.md), [name bounds](role-policy-name-boundary-contract.md) |
| ListRolePolicies | RoleName, Marker, MaxItems | Policy-name page; [required target](required-role-policy-input-contract.md), [name bounds](role-name-reference-boundary-contract.md), [pagination](role-policy-pagination-contract.md), [live mutations](role-policy-mutation-contract.md) |
| DeleteRolePolicy | RoleName, PolicyName | Empty; [required inputs](required-role-policy-input-contract.md), [name bounds](role-policy-name-boundary-contract.md) |
| GetCallerIdentity | none | Account/UserId/Arn bound to the independently known principal; [identity/lifecycle fields](sdk-field-contract.md#lifecycle-reads-and-recreation), [signing and authentication](M1-operation-traceability.md) |
| AssumeRole | RoleArn, RoleSessionName, DurationSeconds, ExternalId | Complete credentials/expiry and AssumedRoleUser, zero PackedPolicySize; [required inputs](required-role-input-contract.md), [session bounds](session-input-boundary-contract.md), [maximum duration](role-input-boundary-contract.md), [conditional boundary decisions](trust-array-authorization-contract.md) |

Shared dimensions have separate evidence: [foreign cursors](foreign-cursor-isolation-contract.md)
cover all five list families in both account configurations; identity-policy
[user arrays](user-array-authorization-contract.md) and
[role arrays](role-array-authorization-contract.md) separate grammar admission
from actual authorization. Trust array order, root/direct delegation, explicit
deny and StringEquals boundary decisions are in the trust contract above.
Core #53 supplies the component observation of hidden rejected-session
allocations; public state reads alone cannot prove that property.

This replaces generic claims that all required inputs or model bounds are still
untested. It does not assert exhaustive combinations, exact default page capacity
from a small collection, simultaneous mutation equivalence, or AWS error order.
The original [October 5 table](M1-input-coverage-audit-2026-10-05.md)
remains historical; its follow-up sections retain individual batch details.

## Concrete T4 transport gap

At the baseline, successful raw GET calls are `signed-get` for GetCallerIdentity
in `internal/probe/probe.go`, `signed-iam-get` for GetUser in `iam.go`, and
`raw-role-get-namespace-and-id` for GetRole in `roles.go`. The other **20
operations lack successful live raw GET fixtures**. The official SDK uses POST;
its wire guard and synthetic 23-shape fixtures do not substitute for those GET
calls. Shared Core routing tests establish common parsing, not every operation's
public wire behavior. Raw POST positives/negatives also need an explicit complete
per-operation inventory rather than inference from the SDK or input helpers.

[Conformance #97](https://github.com/gonz0w/bsdcloud-conformance/issues/97) tracks
all 23 operations with positive and negative raw GET/POST fixtures, independent
field/envelope checks and bounded public cleanup. Preserve or explicitly review
report inventory changes with the native verifier. Resolve this gap before
selecting the final qualification pair; no API expansion is needed.

## PRD requirement and release gate reconciliation

| Requirement | Current local evidence | Remaining acceptance |
| --- | --- | --- |
| PRD-M1-001 / M1-QUERY-001/002, M1-ERROR-001 | 23 SDK operations, success/error guards, required-input and routing controls | Raw GET/POST inventory #97; final source-bound execution and reference observations |
| PRD-M1-002 / IAM-SIGV4-001/002/003 | Independent SDK vectors, raw signing rejection cases, key/token and real-expiry workflow controls | Final native/security/fuzz execution; reference authentication/error ordering |
| PRD-M1-003 / IAM-USER-001, IAM-KEY-001, IAM-PAGE-001 | Fields, rotation, nondisclosure, quotas, boundaries, paging/mutation and foreign cursors mapped above | #97 transport coverage; final native execution and reference outcomes |
| PRD-M1-004 / IAM-POLICY-001/002 | Grammar, atomic replacement, quotas and independent array allow/deny decisions | Final native/fuzz execution and reference authorization/encoding outcomes |
| PRD-M1-005 / IAM-ROLE-001, STS-TRUST-001, STS-SESSION-001, STS-IDENTITY-001 | Role/session fields, both trust paths, conditional boundaries, token binding and real expiry | #97 transport coverage; final native/fuzz execution and reference trust/session differences |
| PRD-M1-006 / IAM-ISOLATION-001, IAM-ID-001 | Stable-ID recreation, ownership and same/different-account fixture/cursor isolation | Final candidate acceptance in [#18](https://github.com/gonz0w/bsdcloud-conformance/issues/18) |
| PRD-M1-007 / IAM-ATOMIC-001, M1-LIMIT-001 | Core cancellation/concurrency/audit/quota components, rejected-session counters, public preservation and lost-response recovery | Final native/security acceptance and [recovery #19](https://github.com/gonz0w/bsdcloud-conformance/issues/19); performance remains separately deferred |
| PRD-M1-008 / M1-AUDIT-001 | Redacted diagnostics, independent audit scan and fail-closed audit components | Final native/security and artifact verification |
| PRD-M1-009 / M1-RESET-001 | Reset, unprivileged startup and distinct-revision upgrade/rollback operator suites | Final candidate acceptance in [#17](https://github.com/gonz0w/bsdcloud-conformance/issues/17) |
| PRD-M1-010 / M1-NATIVE-001, M1-CLIENT-001/002, M1-PERF-001 | Historical native 788 cases per OS; reviewed local 63 CLI/SDK workflow and 28 isolation checks | Exact final source/binary provenance; final native and workflow qualification; dedicated FreeBSD performance deferred |

Release artifact review must retain complete binary/source/toolchain/module
hashes and license/dependency scope. The unchanged CLI has unresolved advisories
and inventory/license gaps; its [approved private isolated-use scope](../engineering/awscli-isolated-use-review.md)
does not approve general installation or redistribution. A clean Go vulnerability
scan does not clear that artifact. No security-critical waiver is introduced.

## Next sequence

1. Implement and review #97 with focused regressions and one bounded local
   public fixture run. Keep the current native/fuzz records unchanged.
2. Review the resulting exact Core/Conformance pair, earlier upgrade binary,
   field/transport inventory and artifact scope. Freeze clean sources before
   building qualification binaries; require matching client-workflow provenance.
3. Run one deliberate local checkpoint: all six native suites (788 cases per OS
   unless a reviewed inventory change is adopted), native components/race where
   supported, and all eleven fuzz targets sequentially for at least ten minutes
   each. Verify reports, sources, binaries, logs, cleanup and artifact scope.
4. Retain [AWS reference #20](https://github.com/gonz0w/bsdcloud-conformance/issues/20)
   and [dedicated performance Core #19](https://github.com/gonz0w/bsdcloud-core/issues/19)
   as deferred, unfulfilled gates. Completing local work cannot close M1 or
   promote C1/C2 while required reference/performance evidence remains absent.

This documentation change needs foundation checks only. No broad Go rerun,
VM boot, real expiry wait, hosted minutes or AWS calls are needed for this review.

## Raw transport follow-up after this baseline review

The [raw GET/POST lifecycles](raw-query-transport-contract.md) implement the #97
local inventory for all 23 operations with paired negative controls, complete
fields, public state/identity preservation and cleanup. They strengthen the
existing raw-role case and retain the 180/788 report inventories. The
[local source-bound receipt](raw-query-transport-evidence-2026-10-07.json)
records all 180 cases passing with clean implementation/Core binary provenance,
public cleanup, process/fixture removal and private audit checks. The audited
three-GET baseline above remains historical. This follow-up needs maintainer
review before selecting the final native/fuzz/artifact qualification pair; it
does not close AWS reference, dedicated performance or M1/C1/C2 acceptance.
