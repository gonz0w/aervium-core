# Bounded M1 AWS reference plan — 2026-10-08

Status: **plan reviewed in Conformance #109; AWS work deferred until local
completion and maintainer testing**. This plan implements
no runner, creates no account/profile/credentials and performs no AWS calls.
It turns the seven observations required by the approved
[Core M1 TDD](https://github.com/gonz0w/bsdcloud-core/blob/a5a4f68e364c38f9e22382f47421853d211df387/docs/milestones/M1-compatibility-identity/TDD.md)
into a bounded first comparison. It is associated with
[Conformance #20](https://github.com/gonz0w/bsdcloud-conformance/issues/20).
The October 8 maintainer decision below supersedes the earlier request to revisit
this gate before M1 closure. Merging this plan approved preparation only; it did
not authorize execution.

## Maintainer scheduling decision — 2026-10-08

Complete the remaining local implementation and qualification first, then let
@gonz0w test the project personally. Only after those steps should the maintainer
revisit whether an AWS comparison is wanted. Neither local completion nor a
successful maintainer test automatically resumes AWS work or authorizes a run.

While deferred, do not implement the AWS-specific runner or safeguards, request
account/credential/budget setup, provision fixtures, or run live AWS calls.
The seven-observation plan below is retained for possible later review. Continue
independent local BSD/SDK/operator development and qualification instead.

This changes scheduling, not observed compatibility: AWS equivalence and the
reference-dependent C1/C2 acceptance criteria remain unverified. Do not block
local development or maintainer testing on this deferred comparison. If a release
is proposed without it, explicitly review the milestone acceptance criteria and
limit its compatibility claims; do not silently count the missing comparison as
passed. Dedicated native AMD64 performance remains separately deferred.

If the maintainer later chooses to resume, finish and review the runner, exact
account/permission/endpoint scope, budget and cleanup procedure before requesting
separate explicit execution authorization.

## First comparison scope

Use the reviewed Go SDK pins and explicit IAM/STS endpoints in the approved AWS
partition/account/region. The existing CLI exception covers private isolated
local use; a public AWS CLI run requires its own artifact approval. Both local
and AWS sides use documented public APIs. Operator reset, filesystem, diagnostics
and process-local quotas are separate local gates, not AWS comparison cases.

The comparison records the expected local contract and observed AWS behavior
separately. It must preserve differences in status, error code/type, namespace,
field presence/defaults and authorization ordering. A difference is not fixed by
silently weakening the local assertion or removing the field from the report.

| Observation and existing test IDs | Bounded public sequence | Evidence to retain |
| --- | --- | --- |
| Policy-return encoding — IAM-USER-001, IAM-POLICY-001, M1-QUERY-001 | Put/Get one inline user policy and one inline role policy containing the supported grammar and URL-sensitive characters; use read-only grants on owned fixtures | Raw-wire encoding classification, SDK-decoded equivalence, required fields and request-ID correlation; retain document equality/hash after declared ARN mapping, with raw documents private |
| Omitted UserName under sessions — IAM-USER-001, STS-SESSION-001, M1-ERROR-001 | Establish an authorized explicit GetUser positive control, then call GetUser with omitted and explicit empty UserName under the same role session | Exact HTTP status, Query error code/type/namespace, field presence and correlated request-ID checks; preserve the difference between omission and empty input |
| Direct-user/account-root trust — STS-TRUST-001, IAM-POLICY-001 | A direct-user trust role, an account-root trust role and an ExternalId role; compare no identity allow, exact role allow, identity deny, trust deny and matching/missing/wrong ExternalId, with restoration between cases | Whether issuance succeeds, modeled rejection details, caller/role/assumed-role identity relationships and independent positive controls; record any boundary/permission interference as setup failure |
| Access-key status — IAM-KEY-001, IAM-SIGV4-003, STS-SESSION-001 | Read using an active fixture key, issue a session, deactivate that key, compare new source-key requests and the already-issued session, then restore the key | Public key metadata, exact source/session outcomes and preservation; secrets are compared only in memory |
| Duration/expiry — STS-SESSION-001, IAM-SIGV4-003 | Use an IAM-user caller and roles with declared duration limits; exercise the existing minimum/role-maximum boundaries and invalid neighbors; observe two 900-second sessions expiring concurrently | Request-bound expiration relationships, valid timestamp formats, pre-expiry positive controls and post-expiry identity/IAM rejection; longer accepted durations are checked by expiration metadata, not a second long wait |
| GetCallerIdentity deny exception — STS-IDENTITY-001, IAM-POLICY-001 | Establish caller identity, install an explicit GetCallerIdentity deny on the owned principal, repeat identity and an ordinary policy-sensitive read, then restore the policy | Complete Account/Arn/UserId relationships, exact responses and a separate permission-denial control |
| Authentication/error ordering — IAM-SIGV4-001/002/003, M1-QUERY-002, M1-ERROR-001 | Read-only owned GetUser/GetCallerIdentity requests with independently signed inputs: valid baseline, unsigned, tampered signature/body, stale signature timestamp and authenticated malformed/duplicate fields | Exact HTTP/error/namespace ordering and required fields; state preservation and positive controls; no hostile-auth mutation requests |

These sequences cover the required E4 observations, not every AWS IAM field,
operation, concurrency behavior or error permutation. Each expansion requires
review of the account/resource/action allowlist and request budget first.

## Prerequisites and bounds

Before implementation is enabled for live use, record the disposable account's
exact ID, approved manager principal/role, partition, region and endpoint allowlist,
run prefix, budget notification, cleanup owner and reviewed permission policy.
The preflight identity must match before any mutation. Refuse root credentials,
existing identities and a prefix collision. Credential material stays in the
local protected mechanism and is never supplied in GitHub inputs or artifacts.

The proposed fixture layout uses **two users and three roles**, with **at most two
keys per fixture user**. The approved hard maxima remain **ten users, ten roles,
two keys per user and thirty minutes total**, including setup, observation and
cleanup. Run one comparison at a time. Cap the first comparison at **300 HTTP attempts**,
including SDK retries, setup and cleanup; stop observations at 240 and reserve
60 for cleanup. Count attempted calls/resources, enforce limits before allocation
and stop observations by minute 25, reserving the final five minutes for cleanup.
Issue the two short-lived sessions early and observe them together, within that
same deadline. A missed expiry observation fails that case rather than extending
the run. No automatic PR, scheduled or hosted AWS execution is added.

Fixtures need ownership/run tags and expiry metadata. Review IAM/STS-only manager
permissions and fixture permission boundaries before execution; policy-writing
and trust grants must not enable purchases or access outside the namespace.
AWS-only safety tags/boundaries are setup metadata, not claimed M1 input parity.
If a guard changes an intended observation, fix/review setup rather than calling
that an AWS compatibility result. The exact IAM policy and grants remain pending
account/principal selection; this document is not an executable permission policy.

[AWS Budgets](https://docs.aws.amazon.com/cost-management/latest/userguide/budgets-create.html)
provides notifications; the project treats alerts as monitoring, not a hard spend
cap. Restrict operations/permissions separately. The earlier account/budget
readiness question is withdrawn under the scheduling decision above. No account
setup, credential collection or provisioning is requested while deferred.

## Normalization and recording

Bind every result to exact Core/client commits, module/toolchain locks, runner
hash, approved scope and execution timestamps. Publish a field-level table with
case ID, input classification, local expected value, normalized observed value,
comparison outcome and a difference explanation. Keep skipped, blocked, failed
and observed outcomes distinct; missing evidence cannot become a pass.

Generated user/role/key/session IDs use stable aliases with separate format,
nonempty, uniqueness and cross-response relationship checks. Map only the declared
account/run-owned ARN components; preserve partition, service, resource type,
path and user/role/session relationships. Dates retain parse/UTC/bounds and
request-relative expiration checks. Policy comparison uses a declared canonical
mapping and also records wire encoding and complete SDK field presence. Request
IDs retain presence/format/header-body correlation checks. Exact status/code/type,
namespace, omitted/default values and rejection order are never normalized away.
Actual secrets/tokens, debug traces, raw HTTP/SDK/audit data and unrelated account
inventory stay private. Use fixed safe labels and bounded receipts, following the
existing redaction contract; review these guards before execution.

## Cleanup and completion

Inventory owned fixtures before/after the run. After each case, verify preservation
or the expected owned mutation and restore known policy/key/trust state. On any
error, stop observations and clean up only identities whose creation/ownership
is established. Delete all owned keys and inline policies before users/roles;
handle reviewed boundary/tag dependencies through the named cleanup owner. A lost
creation response requires public reconciliation, not a blind replacement.
Never delete an unknown or pre-existing resource. Sessions may remain valid until
their recorded expiration; verify the observed expiry controls and report this
limit rather than claiming credential erasure through deletion.

Cleanup failure blocks acceptance and reports only bounded resource type/count
and recovery instructions to the owner; neither retries nor deletion may escape
the approved prefix or deadline. Verify post-run inventory and protected local
credential disposal. The cleanup-owner permission/recovery procedure must be
reviewed alongside the runner before authorization.

If the maintainer later chooses to resume, the remaining preparation work is a
reviewed runtime harness, offline
fixture/transport/account/limit/redaction regressions, the exact permissions and
cleanup policy, and explicit account/budget/scope/owner confirmation. There is
no AWS observation or C1/C2 acceptance yet. Dedicated native AMD64 performance
and intentional final-candidate client/native/fuzz/artifact/report gates remain
separate. Keep #20 open until reviewed source-bound reference evidence exists.
