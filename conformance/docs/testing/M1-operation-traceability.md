# M1 SDK operation traceability

Approved contract: [Core's 23-operation subset](https://github.com/gonz0w/aervium-core/blob/d943177eca188cbdc78edd766d36f7fc4d32f956/docs/milestones/M1-compatibility-identity/operation-scope.md)
and TDD sections 3, 7 and 17, adopted in Core PR #4. This table maps the current
public SDK assertions to every operation. It records developer expectations and
source coverage. [The patched local qualification](M1-local-qualification-2026-10-09.md)
executes the current assertions at merged Core `5a92996` / Conformance `d6755fb`
on both BSDs. Evidence review/personal testing and final release acceptance
remain separate; normalized AWS observations stay deferred. The [policy pagination native refresh](native-bsd.md#verified-policy-pagination-refresh--2026-10-05)
records the assertions present at Core `9b5107ae0b720be6ab0f8667676220c711493b22`
and Conformance `39018882f5aeb9f930d7d08d739784d00a42f57c`: all 180 primary
SDK/diagnostic/audit cases and the separate operator suites pass on both BSDs.
An assertion listed here becomes execution evidence only for its recorded exact
source candidate and passing report.

The [October 7 readiness review](M1-readiness-review-2026-10-07.md) reconciles
the later input helpers, CLI/SDK workflow evidence and all PRD requirements.
It records the audited per-operation raw GET/POST gap. The subsequent
[raw transport lifecycles](raw-query-transport-contract.md) require all 23
operations in each method, independently of this table's SDK assertions.

The combined workload still has 180 cases (161 SDK, 17 diagnostic and two private
audit checks). Existing stable IDs, case names and report schema are preserved.
Generated identities, dates, credentials, messages and request IDs stay in memory;
reports publish booleans. Rows below name representative cases from `RunIAM`
(`iam.go`), `RunRoles` (`roles.go`) and `Run` (`probe.go`). Conditional paging and
cleanup assertions must actually appear and pass in the complete report. Existing
parameterized names can repeat (for example, `valid-duration` at 900 and 7200
seconds); use the stable family and source scenario, not the name alone, to
interpret them.

## All 23 operations

Each negative case below uses the strengthened SDK error check described next.
All observed successful SDK responses in the primary lifecycle now also pass
the [independent success-envelope guard](query-success-contract.md), including
empty-result mutations and cleanup. SDK relationships and public effects remain
separate value/behavior assertions.

| Operation / supported input | Positive case and expected result relationships | Negative case / developer code and HTTP status | Stable family |
| --- | --- | --- | --- |
| CreateUser / UserName, Path | `create-user-fields`: UserName/Path equal request, account-bound Arn, nonempty UserId, nonzero UTC CreateDate; unsupported decoded User fields absent | `duplicate-user`: EntityAlreadyExists / 409; `invalid-user-name`: ValidationError / 400 | IAM-USER-001 |
| GetUser / optional UserName | `case-insensitive-read-stable-id`: all five User fields equal creation; `omitted-name-bootstrap` selects bootstrap | `missing-user`: NoSuchEntity / 404; `implicit-deny`: AccessDenied / 403 | IAM-ID-001 / IAM-USER-001 / IAM-POLICY-001 |
| ListUsers / PathPrefix, Marker, MaxItems | `filtered-user-list`: original single result, then three complete known users across first/next/final pages, exact name order, markers, omitted/maximum page size, empty filter, controlled deletion/insertion between pages with surviving fields and new identity, then public restoration | `invalid-page-size`, `corrupt-marker`, `wrong-action-marker` plus helper wrong-filter/altered/upper-size/wrong-action checks: ValidationError / 400 | IAM-PAGE-001 |
| DeleteUser / UserName | `delete-clean-user`: SDK success after keys/policies removed; `recreate-user-new-id` establishes fresh identity at same Arn | `delete-conflict`: DeleteConflict / 409; `delete-missing-user`: NoSuchEntity / 404 | IAM-USER-001 / IAM-ID-001 |
| CreateAccessKey / optional UserName | `create-user-key`, `omitted-name-second-key-rotation`: selected UserName, developer 20/40-character ID/secret, Active, nonzero UTC CreateDate | `two-key-limit`: LimitExceeded / 409 | IAM-KEY-001 |
| ListAccessKeys / optional UserName, Marker, MaxItems | `omitted-name-list-keys`: exact creation metadata; `first-key-page`, `last-key-page`: complete ordered two-key pages, explicit/omitted target, default/maximum sizes, cursor/size rejections and preserved inventory; creation/cleanup require empty default/maximum pages; separate raw secret non-disclosure check | `list-missing-user-keys`: NoSuchEntity / 404 | IAM-KEY-001 / IAM-PAGE-001 |
| UpdateAccessKey / optional UserName, AccessKeyId, Status | `omitted-name-disable-key`, `reactivate-key`: SDK success; STS rejects inactive key and subsequent user call works after reactivation | `invalid-key-status`: ValidationError / 400 | IAM-KEY-001 / IAM-SIGV4-003 |
| DeleteAccessKey / optional UserName, AccessKeyId | `omitted-name-delete-key`, `rotation-key-cleanup`: SDK success; `deleted-key-authentication-rejected` establishes revocation | `delete-missing-key`: NoSuchEntity / 404 | IAM-KEY-001 / IAM-SIGV4-003 |
| PutUserPolicy / UserName, PolicyName, PolicyDocument | `put-user-policy`, `put-explicit-deny`: SDK success and public allow/deny effects; submitted text retrieved exactly | `malformed-replacement-rejected`: MalformedPolicyDocument / 400; `policy-self-escalation-denied`: AccessDenied / 403 | IAM-USER-001 / IAM-POLICY-001/002 |
| GetUserPolicy / UserName, PolicyName | `encoded-policy-roundtrip`: exact UserName/PolicyName and successful URL decoding to submitted document text | `missing-user-policy`: NoSuchEntity / 404 | IAM-USER-001 |
| ListUserPolicies / UserName, Marker, MaxItems | `first-policy-page`, `last-policy-page`: original deny/read pages plus three known names across first/next/final pages, distinct opaque markers, omitted/maximum sizes, empty end cursor and original names/documents restored | `list-missing-user-policies`: NoSuchEntity / 404; helper changed-user/altered/wrong-action/0/1001 checks: ValidationError / 400 | IAM-PAGE-001 / IAM-USER-001 |
| DeleteUserPolicy / UserName, PolicyName | `delete-user-policy`, `last-policy-cleanup`: SDK success, repeated deletion rejects and user cleanup succeeds | `delete-missing-user-policy`: NoSuchEntity / 404 | IAM-USER-001 |
| CreateRole / RoleName, AssumeRolePolicyDocument, Path, Description, MaxSessionDuration | `role-fields-and-encoded-trust`: all supported Role fields, decoded submitted trust, account-bound Arn, valid date; `default-role-fields`: peer explicit 3600/empty Description plus temporary omitted-field defaults, 43200 role duration/1000-character Description, adjacent rejection preservation and complete cleanup | `duplicate-role`: EntityAlreadyExists / 409; `invalid-role-name`: ValidationError / 400; invalid trust cases: MalformedPolicyDocument / 400 | IAM-ROLE-001 / STS-TRUST-001 |
| GetRole / RoleName | `case-insensitive-role-stable-id`: all supported Role fields equal creation, including trust/Description/duration and absent unsupported decoded fields | `missing-role`: NoSuchEntity / 404; `session-implicit-deny`: AccessDenied / 403 | IAM-ID-001 / IAM-ROLE-001 / IAM-POLICY-001 |
| ListRoles / PathPrefix, Marker, MaxItems | `first-role-page`, `last-role-page`: original two-role checks plus three complete known roles across bounded first/next/final pages; distinct opaque markers, omitted/maximum sizes, empty filter, controlled unseen-role replacement and public restoration | `role-page-bounds`, `corrupt-role-marker`, `wrong-role-filter-marker` plus helper altered/upper-size/wrong-action checks: ValidationError / 400 | IAM-PAGE-001 |
| DeleteRole / RoleName | `delete-clean-role`, `delete-other-role`: SDK success; old session rejects; recreated role has new immutable ID | `role-delete-conflict`: DeleteConflict / 409; `delete-missing-role`: NoSuchEntity / 404 | IAM-ROLE-001 / STS-SESSION-001 / IAM-ID-001 |
| UpdateAssumeRolePolicy / RoleName, PolicyDocument | `replace-trust-with-root`, `replace-direct-trust`, `install-external-id-condition`: SDK success, public root/direct/ExternalId authorization changes | `invalid-trust-replacement-rejected`: MalformedPolicyDocument / 400; old trust still works | IAM-ROLE-001 / STS-TRUST-001 / IAM-POLICY-002 |
| PutRolePolicy / RoleName, PolicyName, PolicyDocument | `put-role-policy-read`, `put-role-policy-second`, `put-explicit-role-deny`: SDK success, public current-session allow/deny and retrieval | `unsupported-role-policy-rejected`: MalformedPolicyDocument / 400; old policy preserved | IAM-ROLE-001 / IAM-POLICY-002 |
| GetRolePolicy / RoleName, PolicyName | `encoded-role-policy-roundtrip`: exact RoleName/PolicyName and decoded submitted document text | `missing-role-policy`: NoSuchEntity / 404 | IAM-ROLE-001 |
| ListRolePolicies / RoleName, Marker, MaxItems | `first-role-policy-page`, `last-role-policy-page`: original read/second pages plus three known names across first/next/final pages, distinct opaque markers, omitted/maximum sizes, empty end cursor and original names/documents restored | `wrong-target-role-policy-marker` and helper changed-role/altered/wrong-action/0/1001 checks: ValidationError / 400 | IAM-PAGE-001 |
| DeleteRolePolicy / RoleName, PolicyName | `delete-role-policy`, `role-policy-cleanup-read`: SDK success, live-session deny removal and role cleanup | `delete-missing-role-policy`: NoSuchEntity / 404 | IAM-ROLE-001 / STS-SESSION-001 |
| GetCallerIdentity / no operation inputs | `official-sdk-post`, `created-user-identity`, `issued-session-identity`: exact configured Account and known UserId/Arn relationships; action-policy deny does not deny identity | `inactive-key-authentication-rejected`, `missing-token-rejected`: UnrecognizedClientException / 403 | STS-IDENTITY-001 / IAM-SIGV4-003 |
| AssumeRole / RoleArn, RoleSessionName, DurationSeconds, ExternalId | `modeled-session-credentials`: generated key/secret/token lengths, expiration range, role-ID/session-name and Arn relationship, PackedPolicySize zero; duration and ExternalId cases use public clients; `modeled-session-credentials` also requires a temporary 43200-second issuance, usable credentials and rejection after role deletion | `root-trust-needs-identity-allow`: AccessDenied / 403; `invalid-duration-899`: ValidationError / 400 | STS-TRUST-001 / STS-SESSION-001 |

Key/token lengths are developer assertions, not universal AWS formats. User/role
absence checks cover decoded SDK values and cannot prove every wire omission.
The [focused field contract](sdk-field-contract.md) and [raw error contract](query-error-contract.md)
detail their independent checks.

The [required role/session input helper](required-role-input-contract.md), inside
`default-role-fields` and `modeled-session-credentials`, adds omitted/empty
required-field ValidationError/400 wire assertions for CreateRole, GetRole,
DeleteRole, UpdateAssumeRolePolicy and AssumeRole. Every rejection preserves the
complete known role inventory, including exact trust text. These raw signed
requests reach the server despite SDK local required-field validation; all other
operation fields stay valid. Existing positive SDK cases remain unchanged.

The [required role-policy helper](required-role-policy-input-contract.md), inside
`session-current-policy-allow` and `encoded-role-policy-roundtrip`, adds all 16
omitted/empty required-field negatives for PutRolePolicy, GetRolePolicy,
ListRolePolicies and DeleteRolePolicy. Each complete ValidationError/400 wire
response is followed by exact role/policy state and live session access checks;
an independent bounded final verification still runs after failure/cancellation.

The [required user-policy helper](required-user-policy-input-contract.md), inside
`get-caller-bypasses-policy-deny` and `first-policy-page`, adds all 16 omitted/empty
required-field wire rejections for PutUserPolicy, GetUserPolicy, ListUserPolicies
and DeleteUserPolicy. Every rejection preserves user fields, original key metadata,
original and bootstrap policy names/documents, user action denial and usable
caller identity. A known-name public bootstrap document snapshot establishes its
preservation baseline; independent final verification still runs after failure.

The [required user/key helper](required-user-key-input-contract.md), inside
`omitted-name-second-key-rotation`, `two-key-limit` and `delete-conflict`, adds
ten omitted/empty required-field wire negatives for CreateUser, DeleteUser,
UpdateAccessKey and DeleteAccessKey. Each rejection preserves both users, both
probe keys, the known bootstrap key/date, policies, live access and both probe
identities. This completes the approved subset's 29 required operation/field pairs
(58 negatives across 17 operations); optional values/model bounds remain separate.

The [session key target helper](session-key-target-contract.md), inside
`session-omitted-key-user-rejected` and `explicit-user-role-operation`, adds
omitted and empty optional UserName wire rejections for all four key operations.
It grants exact-user key actions temporarily to the existing session, verifies
complete original state after every rejection, then exercises explicit-target
creation/status/revocation with one additional key. Independent cleanup removes
only owned additions and verifies the original baseline after failure/cancellation.
These developer assertions do not freeze AWS error ordering or close optional
target rules under other principals and remaining model boundaries.

The [optional IAM user target helper](optional-user-key-target-contract.md),
inside the existing rotation/limit/delete-conflict cases, adds empty and missing
UserName controls for GetUser and all four key operations under bootstrap and
ordinary-user credentials. Empty names require ValidationError/400; absent
targets require NoSuchEntity/404 for bootstrap and AccessDenied/403 for the
ordinary exact-resource caller. Every wire rejection preserves the complete
two-user/three-key inventories, policy names/texts and both probe identities,
with bounded independent final verification. Required-input requests retain
their exact separate inventory; model bounds and AWS ordering remain open.

The [access-key input boundary helper](access-key-input-boundary-contract.md)
adds sixteen signed controls inside the existing rotation/limit/delete-conflict
cases: Update/Delete ID lengths 15/16/128/129, invalid ASCII/UTF-8 characters,
and four invalid Update status spellings. Well-formed absent 16/128-character IDs
require NoSuchEntity/404; malformed IDs/status require ValidationError/400.
Every response preserves full original user/key/policy state and both live probe
identities. Its bounded final verification and request inventory remain separate
from required/optional user-target checks; other model bounds stay open.

The [existing-user name boundary helper](existing-user-name-boundary-contract.md)
adds 53 signed controls inside the same rotation/limit/delete-conflict cases.
All ten existing-name operations admit absent 65/128-character names, requiring
NoSuchEntity/404 for bootstrap and AccessDenied/403 for the ordinary exact-resource
caller. Bootstrap rejects 129 characters on all ten inputs, and CreateUser still
rejects 65/128/129. Every response preserves complete users, key metadata,
policies and both probe identities, with independent bounded final verification.
This coverage requires the companion Core model-validation fix; other name/path
bounds and reference ordering remain separate.

The [user creation/path boundary helper](user-create-path-boundary-contract.md)
strengthens omitted-name-bootstrap and filtered-user-list. One/64-character
names, omitted/explicit root Path, a 512-character escaped path/ARN and fresh IDs
are checked by complete create/read/list fields. Five positive prefixes and
twenty invalid name/path/prefix controls preserve expected inventories. Two
independently proposed absent names bound all cleanup targets; fresh bounded
cleanup restores the original inventory after lost responses/cancellation.
The helper adds 76 SDK calls and three sequential temporary-user creations,
with unchanged report cases/schema and no key/policy/role/session allocation.

The [role creation/path helper](role-create-path-boundary-contract.md) strengthens
default-role-fields, first-role-page and modeled-session-credentials. One/64-name
creation, root/512-character paths and five positive ListRoles prefixes require
complete fields, submitted trust, default duration, absent Description and fresh
IDs. Twenty invalid name/path/prefix controls preserve known role inventories.
Only two independently proposed absent names become cleanup targets; fresh
bounded cleanup proves restoration after lost responses/cancellation. The batch
adds 76 SDK calls and three sequential roles, with no user/key/inline-policy/
session allocation, unchanged reports, and no change to the earlier role helper.

The [role-name reference helper](role-name-reference-boundary-contract.md)
strengthens session-current-policy-allow and encoded-role-policy-roundtrip with
98 signed controls across GetRole, DeleteRole, UpdateAssumeRolePolicy and all four
role-policy operations. Both callers admit absent one/64-character names, with
bootstrap NoSuchEntity/404 and exact-resource session AccessDenied/403. Both
reject 65 characters, empty, space, disallowed punctuation and non-ASCII with
ValidationError/400. Every response preserves complete roles, original policy
names/texts, empty peer policies and live session access. Passing execution adds
698 bounded calls, no successful mutation/allocation, and independent final
verification. Required-role-policy requests retain their own 124-call inventory.

The [role inline-policy name helper](role-policy-name-boundary-contract.md)
strengthens the same two cases with successful one/128-name put/get/list/delete
lifecycles and forty signed Put/Get/Delete controls under bootstrap/session
credentials. Five invalid forms reject under both callers; admitted absent
Get/Delete targets reach lookup or authorization, and admitted session Put rejects.
Complete roles/trust, original policy names/text, empty peer policies and session
access survive. Only two proven-absent temporary names become cleanup targets;
fresh bounded cleanup restores originals after failure/cancellation. Passing
execution adds 342 calls and two sequential inline policies, no users/keys/roles/
sessions, with unchanged reports and earlier helper request inventories.

The [user inline-policy name helper](user-policy-name-boundary-contract.md)
strengthens omitted-name-second-key-rotation, two-key-limit and delete-conflict
with successful one/128-name put/get/list/delete lifecycles and forty signed
Put/Get/Delete controls under bootstrap/ordinary-user credentials. Five invalid
forms reject under both callers; admitted absent targets reach lookup or
authorization and admitted ordinary-user Put rejects. Complete users, original
keys/policies, omitted-name GetUser and both probe identities survive. Only two
proven-absent temporary names become cleanup targets; fresh bounded cleanup
restores originals after failure/cancellation. Passing execution adds 538 calls
and two sequential inline policies, no users/keys/roles/sessions, with unchanged
reports and earlier user/key request inventories.

The [user policy-document helper](user-policy-document-input-contract.md)
strengthens the same user/key cases with three sequential put/get/list/delete
lifecycles: allowed whitespace/Latin-1 metadata, ASCII-escaped Unicode and exactly
131,072 characters (131,075 UTF-8 bytes). Twenty-eight signed controls exercise
seven malformed documents on existing/absent policy targets under both callers,
requiring bootstrap MalformedPolicyDocument/400 or user AccessDenied/403 and
complete original state/identity preservation. Fixed-name bounded cleanup
restores the baseline after loss/cancellation. Passing execution adds 427 calls,
three temporary policy creations and no users/keys/roles/sessions, with unchanged
reports, SDK pins and earlier user/key request inventories.

## SDK error decoding

`errorCode` now requires both `smithy.APIError` and the official AWS HTTP
`ResponseError` wrapper, through nested operation errors. It checks exact code
and developer HTTP status, a nonblank decoded message bounded at 1,024 bytes,
client/unknown fault class, a 32-hex SDK request ID and exactly one matching
`X-Amzn-Requestid` header. Bare API errors, transport/local validation errors,
wrong statuses, server faults, missing messages and missing/corrupt/duplicate
header metadata reject. The nine explicitly admitted code/status pairs are the
ones used by the current SDK/operator checks, not a general AWS error catalogue.

`TestSDKErrorContractRegressions` corrupts those independent decoded properties.
`TestSDKQueryErrorDecoding` invokes the pinned IAM/STS clients against synthetic
in-memory HTTP responses, covering modeled and generic errors, wrong statuses,
invalid request IDs and oversized messages. No socket or AWS call occurs.
The SDK assigns modeled sender errors FaultClient, but leaves generic Query
errors FaultUnknown. Its request-ID retriever gives the HTTP header precedence;
a different valid XML RequestId can therefore still produce matching SDK/header
metadata. The test explicitly records that behavior. Generic error messages can
also fall back to the code when the wire message is absent. These SDK checks do
not independently prove the XML RequestId, Type, Message, namespace or framing;
the bounded raw validator remains a separate assertion for its recorded cases.

The same helper is shared by diagnostics, reset, isolation, recovery and cleanup.
Their stable report inventories remain unchanged. Public effects and cleanup must
still pass; a matching error code alone cannot mask a corrupt HTTP result.

## Success envelopes and defaults

The [focused success contract](query-success-contract.md) records the exact
23-operation wire shapes, empty/optional fields, pagination and UTC timestamps.
Bootstrap/created-user defaults, complete default-role fields, omitted versus
explicit empty Description and optional STS response omission now have additional
assertions in existing cases. A new bounded synthetic success fuzz target joins
the eleven-target release inventory. Its separate [ten-minute checkpoint](https://github.com/gonz0w/aervium-core/blob/df6cebbfa4a674c0010f3552fa15055dd537ceeb/docs/testing/M1-query-success-fuzz-evidence-2026-10-04.md)
passed 38,168,821 executions on the merged implementation; aggregate evidence
was maintainer-reviewed/merged in [Core PR #31](https://github.com/gonz0w/aervium-core/pull/31)
at `a8d8ec02f6576d7ded1bc9e40689e7851cd03ac1`.

The [ListUsers pagination contract](user-pagination-contract.md) closes the
fixed-fixture multi-page SDK gap and adds a controlled deletion/insertion between
pages within the existing `filtered-user-list` case. Live ordered developer pages
must include the new user and omit the deleted user while preserving surviving
fields. This does not claim snapshot pagination, simultaneous-write stress or
AWS mutation equivalence.

The [rejected-mutation state contract](rejected-mutation-state.md) maps twenty-two
existing rejection cases to immediate known-field, current-status and exact-policy
reads. This adds observable-state preservation for duplicate creations, key cap,
invalid status, denied/malformed policies, unsupported user creation, malformed
role creation/trust and delete conflicts. Invalid-name cases compare complete
account inventories; repeated policy/entity deletions preserve absence and
surviving fields. All currently declared direct IAM mutation-rejection cases are
covered without changing report inventories.

The [ListRoles pagination contract](role-pagination-contract.md) adds a fixed
three-role walk and default/empty/cursor checks within `first-role-page`. A second
walk deletes the unseen temporary role, creates a distinct-ID replacement and
resumes the original opaque cursor, requiring preserved survivor/replacement
fields and correct next/final markers. A fresh list verifies current state and
public cleanup restores both original roles. All 180 cases pass locally against
reviewed Core `0137468f4a56f9211c1483d718c1c1aa7547143b`; the native refresh
above executes both role helpers at its exact merged pair. Additional interleavings,
AWS mutation equivalence and final-candidate native/reference acceptance remain
separate.

The [ListUserPolicies contract](user-policy-pagination-contract.md) extends the
existing first-policy-page case with one temporary policy and 23 bounded calls.
Three exact pages, default/maximum sizes, cursor/size rejection, an empty end
page after removing the temporary policy and complete original-policy restoration
pass locally. Ordered 180-case reports/schema and SDK pins remain unchanged.
The [policy native refresh](native-bsd.md#verified-policy-pagination-refresh--2026-10-05)
executes both policy helpers at its exact merged pair. Historical fuzz sources,
additional interleavings, reference and final-candidate acceptance remain separate.

The [ListRolePolicies contract](role-policy-pagination-contract.md) extends the
existing first-role-policy-page case with the equivalent 23-call bounded helper.
Three exact pages, default/maximum sizes, cursor/size rejection, an empty end
page after temporary-policy removal and complete original-policy restoration
pass locally. Original last-page/wrong-target cases and ordered 180-case reports,
schema and SDK pins remain unchanged. The policy native refresh above executes
both policy helpers at its exact merged pair; historical fuzz sources, additional
interleavings, reference and final-candidate acceptance remain separate.

## Supported-input audit

The [2026-10-05 operation-by-operation audit](M1-input-coverage-audit-2026-10-05.md)
compares every approved request subset with current public assertions and Core
component coverage. It identifies concrete model/default boundaries, cursor
isolation and mutation scenarios for subsequent batches. The first implementation
batch adds [ListAccessKeys bounds, target/cursor bindings and empty collections](key-pagination-contract.md)
inside existing cases, with 17 additional read/rejected-read calls, no allocations
and unchanged ordered reports. Historical native/fuzz records retain their exact
older candidates; this change requires its own recorded execution.

The [role input boundary batch](role-input-boundary-contract.md) adds omitted
Path/Description/duration, explicit role duration minimum/global maximum,
maximum Unicode Description and six adjacent invalid creations with complete
public inventory preservation. One extra global-maximum session must carry
complete fields, authenticate the known identity and reject after role cleanup.
The helper adds 34 bounded calls and restores its two-role baseline; ordered
reports remain unchanged. Broader required/empty/boundary inputs and hidden
session allocations remain explicit follow-ups.

## Remaining release coverage

The [session result contract](session-result-contract.md) requires complete
decoded credential/identity fields and request-bound lifetime for all eight
successful primary AssumeRole calls. Default and explicit 900/7200-second
durations, root delegation, ExternalId, malformed-replacement preservation and
explicit trust rebinding share the predicate. Repeated names require distinct
key IDs, secrets and tokens. Nine existing report entries cover those eight
calls; report inventories and resource counts are unchanged.

The [role policy-document helper](role-policy-document-input-contract.md)
composes inside session-current-policy-allow and encoded-role-policy-roundtrip.
Three successful documents cover allowed whitespace/Latin-1 metadata, escaped
Unicode and the 131,072-character maximum with exact decoded retrieval. Twenty-eight
signed malformed documents target original/proposed names under bootstrap/session,
requiring MalformedPolicyDocument/400 or AccessDenied/403 with the actual token.
Both complete roles/trusts, originals, empty peer inventory and session GetRole
survive every response and fresh bounded cleanup. The 271-call batch preserves
all report entries and earlier helper inventories; trust documents, aggregate
quotas, broader combinations and normalized AWS ordering remain separate.

The [role creation trust-document helper](create-role-trust-document-contract.md)
composes inside session-current-policy-allow and encoded-role-policy-roundtrip.
Three sequential creations test exact whitespace/Latin-1/escaped-Unicode/model-
maximum trust text, complete defaults, distinct IDs and empty temporary policies.
Fourteen signed malformed documents require bootstrap MalformedPolicyDocument/400
or session AccessDenied/403 with its actual token. Both original roles/trusts,
policies, peer inventory and live session survive every response and fresh bounded
fixed-name cleanup. The 193-call batch leaves report entries and earlier helper
inventories unchanged; replacement/quota/grammar/reference acceptance stays open.

The [trust replacement document helper](update-trust-document-contract.md)
composes inside session-current-policy-allow and encoded-role-policy-roundtrip.
Three successful replacements/restorations require exact whitespace/Latin-1/
escaped-Unicode/model-maximum trust and every other role/policy/session field.
Twenty-eight malformed-document controls require reader MalformedPolicyDocument/
400, absent-target NoSuchEntity/404 or session AccessDenied/403 with the actual
token, followed by full original preservation. Successful-write cleanup restores
only independently supplied original trust; rejection cleanup is read-only.
The 263-call batch preserves report entries, resources and earlier inventories;
aggregate quotas, grammar, session inputs and reference acceptance remain open.

The [user aggregate-policy quota helper](user-policy-quota-contract.md) composes
inside the existing user/key preservation cases. It admits aggregate 2,047/2,048
characters with Latin-1 metadata, repeats/replaces at capacity, preserves outer
whitespace and proves capacity release after deletion. Six signed creation/
replacement controls require bootstrap LimitExceeded/409 or ordinary-user
AccessDenied/403, followed by exact known policy/key/user/identity reads. Fresh
bounded cleanup deletes only two proven-absent names; the 182-call batch leaves
reports and earlier helper inventories unchanged. Role/trust quotas, local count
limits, broader grammar and reference ordering remain separate.

The [role aggregate-policy quota helper](role-policy-quota-contract.md) composes
inside the existing role document-input preservation cases. It admits aggregate
10,239/10,240 characters with literal Latin-1 metadata, repeats/replaces at
capacity, preserves whitespace and demonstrates capacity release after deletion.
Six signed creation/replacement controls require bootstrap LimitExceeded/409 or
session AccessDenied/403 with the actual token, followed by complete role/trust/
policy fields and usable session GetRole. Fresh bounded cleanup owns only two
proven-absent names. The additional 120 calls preserve reports and previous
inventories. Trust quotas, local count caps, grammar and reference ordering
remain separate; full/native/fuzz acceptance stays at deliberate checkpoints.

The [trust replacement quota helper](update-trust-quota-contract.md) composes
inside the existing role/session preservation cases. Four SDK replacements check
2,047/2,048 characters, repetition and outer whitespace; six signed overflow
controls require bootstrap LimitExceeded/409 or NoSuchEntity/404 versus session
AccessDenied/403 with the actual token. Complete original/modified roles and
inline policies survive every control. Fresh bounded restoration submits only
known original reader trust and verifies even after failure. The 83 additional
calls leave reports and earlier helper plans unchanged. Creation quota, local
count caps, grammar/session inputs and final/reference acceptance remain open.

The [trust creation quota helper](create-trust-quota-contract.md) composes inside
the existing role/session preservation cases. Three sequential 2,047/2,048/
outer-whitespace creations require fresh IDs, exact fields/defaults, empty policies,
and complete original state before and after deletion. Four signed controls
distinguish bootstrap LimitExceeded/409 or EntityAlreadyExists/409 from actual
session AccessDenied/403. Fresh bounded cleanup owns only the fixed name proven
absent and attempts all stages after earlier failure. The 100 additional calls
preserve reports and earlier helper plans. Local count caps, grammar/session/
cursor inputs and final/reference acceptance remain open; adjustable quotas are
not established by these default creation/replacement checks.

The [local user policy-count helper](user-policy-count-contract.md) composes inside
the existing user/key preservation cases. Nine temporary denies fill ten slots;
two replacements preserve capacity and exact whitespace. Four signed controls
require bootstrap LimitExceeded/409 or MalformedPolicyDocument/400 versus user
AccessDenied/403, with every proposed valid document fitting the character quota.
Deletion frees a slot for the tenth owned name. Complete user/key/policy/identity
reads and fresh bounded cleanup of ten proven-absent names preserve originals.
The 356 additional calls leave reports and earlier helper plans unchanged.
Role count coverage, broader grammar/session/cursor inputs and final/reference
acceptance remain open; this checks a local count cap rather than an AWS limit.


The [local role policy-count helper](role-policy-count-contract.md) adds
251 public calls for ten-slot fill, same/whitespace replacement, four signed
count/grammar/authorization controls and reclaimed capacity. Proposed eleventh
policy text fits the aggregate quota. Complete roles/trusts, both originals,
exact temporary policies and usable session GetRole survive after every control.
Fresh bounded cleanup attempts all eighteen Delete/Get stages for nine
proven-absent fixed names and the original baseline despite earlier failure.
Existing role document/quota plans and ordered report inventories stay unchanged.
Both local user/role count caps now have public coverage; broader grammar,
session/cursor inputs and final/reference acceptance remain open.


The [role policy-grammar helper](role-policy-grammar-contract.md) adds five
admitted object/array/metadata/duplicate-statement forms, including exactly 64
entries and whitespace replacement. Seventeen malformed documents under both
bootstrap/session callers reject 65 statements, duplicate/unknown keys,
unsupported constructs, invalid array members, globs and metadata/effect/version.
All candidates fit aggregate size, isolating grammar. Exact known policies,
complete roles/trusts and session access survive after every response. A fresh
bounded finalizer removes only one proven-absent fixed name and checks original
state despite earlier cleanup failure. The 327-call batch leaves earlier helper
plans and reports unchanged. User/trust grammar, independently observed array
authorization, session/cursor inputs and final/reference acceptance remain open.


The [user policy-grammar helper](user-policy-grammar-contract.md) adds four
admitted object/array/metadata/duplicate-entry/whitespace forms and sixteen
malformed replacements under bootstrap/ordinary-user callers. Every candidate
fits the smaller aggregate quota. Complete users, all three keys, exact original/
temporary/bootstrap policies, omitted-name GetUser and both probe identities
survive after every response. Fresh bounded cleanup owns only one proven-absent
fixed name and verifies original state despite earlier removal/absence failure.
The 457-call addition leaves reports and earlier helper plans unchanged. Role
checks separately isolate the local 64/65-statement boundary. Trust grammar,
independently observed array authorization, session/cursor inputs and final/
reference acceptance remain open.


The [trust replacement grammar helper](update-trust-grammar-contract.md) adds
five admitted metadata/Action/Principal/Statement/ExternalId array forms and
27 malformed replacements under bootstrap/the actual session. Candidates fit the
trust quota; original direct-user authority is preserved or narrowed. Six public
reads after each response require complete roles/trusts, both original policies,
empty peer policies and usable session access. Fresh bounded finalization restores
only the independently supplied original reader trust and verifies original state
even after a failed restoration write. The 426-call addition leaves reports and
prior helper plans unchanged. Creation grammar, independently observed array/
condition authorization, session/cursor inputs and final/reference acceptance stay open.


The [trust creation grammar helper](create-trust-grammar-contract.md) adds five
complete creation/deletion cycles with distinct IDs/defaults and 27 malformed
forms under bootstrap/the actual session. The unchanged known-principal fixture
generator is shared with replacement checks; every candidate fits the trust
quota. Each control requires explicit absence and six original role/policy/session
reads; each admitted cycle additionally requires exact temporary fields/trust,
empty policies and the complete three-role inventory. Fresh bounded cleanup owns
one proven-absent fixed name and verifies original state despite removal/absence
failure. The 532-call addition leaves reports and earlier plans unchanged.
Creation/replacement grammar admission is now checked locally; independent
array/condition authorization, session/cursor inputs and final/reference acceptance
remain open.


The [trust array authorization helper](trust-array-authorization-contract.md)
adds six trust phases, seven complete usable fresh sessions and eight paired
SDK/raw denied decisions. Both principal orders, account-root delegation without
identity allow, both ExternalId array values, missing/wrong/case-changed values
and explicit deny in both statement orders are checked independently. All eight
original role/policy/user/session reads survive after each replacement/decision.
Fresh bounded restoration owns only the independently supplied original reader
trust; outer role/process teardown owns the seven issued sessions. The 228-call
addition keeps reports and earlier helper plans unchanged. Identity-policy
Action/Resource array decisions, session/cursor inputs, denied issuance allocation
and final/reference acceptance remain separate.


The [user array authorization helper](user-array-authorization-contract.md)
adds eight identity-policy phases, seventeen admitted SDK reads and nineteen
paired SDK/raw denials. Both Action/Resource array orders, exact member matching,
ungranted action/resource controls and selective/all-action explicit deny in both
statement orders have independent decisions after replacing only the known
probe-owned read policy. Nine administrator/STS baseline reads preserve complete
users, all three keys, exact current/bootstrap policies and both identities even
while ordinary reads deny. Fresh bounded restoration puts only the supplied
original text, then independently attempts original baseline and omitted-name
user/key access despite earlier failure. The 482-call addition leaves reports
and earlier plans unchanged. Role-session array decisions, session/cursor inputs
and final/reference acceptance remain open.

The [role-session array authorization helper](role-array-authorization-contract.md)
replace both known policy grants before independent Action/Resource decisions.
Seventeen complete SDK reads allow; nineteen paired SDK/raw decisions deny,
forwarding the actual retained session token. Complete roles/trusts, both exact
current policies, empty peer policies and STS identity survive each response.
Fresh bounded restoration attempts both original puts and verifies original
state/access despite earlier cleanup failure. The 350-call addition preserves
report entries and allocates no resources or sessions.
Session/cursor inputs and final/reference acceptance remain separate.

The [session input boundary helper](session-input-boundary-contract.md)
add three complete usable session controls and 32 signed wire rejections for
name/ExternalId bounds, duration representations/local limits and malformed or
admitted absent role ARNs. Eleven public baseline reads preserve known roles,
policies, source user/key and source/retained identities after every group.
Fresh bounded final verification adds no repair writes; outer role/process
teardown owns the issued sessions. The 448-call addition keeps reports unchanged.
Conditional boundary combinations, hidden allocation and final/reference
acceptance remain separate.

The [user-policy cursor mutation helper](user-policy-mutation-contract.md)
reuses opaque cursors across unseen deletion/reinsertion, emitted-name deletion,
reinsertion before the cursor and an empty final page. Complete users, keys,
original/bootstrap policies and source identity survive each group. Fresh bounded
cleanup owns only two independently proven-absent temporary names. The 190-call
addition preserves existing report entries and allocates no user/key/role/session.
Foreign cursor and other mutation walks remain separate.

The [lifecycle field checks](sdk-field-contract.md#lifecycle-reads-and-recreation)
strengthen thirteen existing authorization, denial-exception, key reactivation
and user/key recreation cases. User/Role reads require complete known fields;
all six successful primary SDK GetCallerIdentity calls require configured account
and independent user/session identity relationships. Recreation requires complete
creation fields alongside the existing fresh-ID and old-credential rejection
checks. No calls, resources or report entries are added.

The [current eleven-target checkpoint](https://github.com/gonz0w/aervium-core/blob/665e5ba7b1e245acb0726f2f3ad7fc5213d377fa/docs/testing/M1-release-fuzz-evidence-2026-10-04.md) passes one sequential run at
maintainer-merged Core `092dba2335546c77ce75a62ce6f4d1b39938e369` and Conformance
`8cc2213896d5d96a7db543d47d3634712491eae9`: 368,727,058 executions, each target
with at least 605 observed mutation seconds. All eight Core and three Conformance
targets start with empty isolated generated-corpus caches and four workers.
Independent verification checks the complete declared inventory, Git source blobs,
pinned Go archive/distribution, sequential timing, log/PASS/exit, generated corpus
and populated module caches. The aggregate evidence was maintainer-reviewed/merged in [Core PR #39](https://github.com/gonz0w/aervium-core/pull/39),
with companion [Conformance PR #40](https://github.com/gonz0w/aervium-conformance/pull/40). Final release-candidate selection/refresh remains
separate; these macOS mutation results do not extend the native BSD checkpoint
to later documentation or release SHAs.

This table closes the operation-to-SDK-case inventory. The readiness review
maps the later defaults, boundaries, empty collections, rejection preservation,
grammar/authorization and cursor helpers to current source coverage. Reviewed
[CLI/SDK workflows](client-workflows.md) now have source-bound passing evidence.
The raw transport follow-up supplies local coverage for #97, with unchanged
reports. Outstanding acceptance includes its maintainer review, reviewed normalized
AWS field/error/status observations and differences, exact final-candidate
native/operator/workflow qualification, eleven-target extended fuzz and release
artifact review. Historical native results predate the later input helpers.
Broader input/mutation combinations are not inferred from representative cases.

AWS reference testing and the dedicated amd64 performance measurement remain
deferred at the maintainer's request, with their acceptance criteria unchanged. The operation inventory and local
SDK assertions do not establish M1 or released C1/C2 acceptance.

The [role-policy cursor mutation checks](role-policy-mutation-contract.md)
reuse opaque cursors across unseen deletion/reinsertion, emitted-name deletion,
reinsertion before the cursor and an empty final page. Complete role fields/trust,
original/peer policies, source user/key and source/retained identities survive each
group, together with the retained session's authorized role read. Fresh bounded
cleanup owns only two proven-absent names. The 252-call addition preserves reports
and allocates no user/key/role/session.
Foreign key/user-policy/role-policy cursors, key mutation walks and final/reference
acceptance remain open. Historical native/fuzz source pairs retain their scope.

The [access-key cursor mutation checks](key-mutation-contract.md)
use one proven-absent temporary user and three sequential key allocations, with
at most two coexisting. Eight pages cover inactive metadata, unseen/emitted
key deletion and replacement before/after the saved cursor. Complete original
users/keys/policies and both probe identities remain usable. Fresh bounded cleanup
uses only validated allocation IDs; unknown allocations retain failure and belong
to process teardown. The 277-call addition preserves existing report entries.
The [foreign cursor isolation checks](foreign-cursor-isolation-contract.md)
complete all five scoped list families in both directions across independent
same-account and different-account fixtures. Equal target/policy names and ARNs
cannot make foreign key/user-policy/role-policy markers valid locally. Both
fixtures' original identities and public state survive each rejection; own final
pages succeed and bounded cleanup restores only owned temporary keys/policies.
The helper adds 370 calls per pair within the existing public-state-unchanged
checks, retaining all 181 isolation report entries. Unknown lost/malformed key
allocations retain failure and belong to enclosing process teardown. Remaining
session inputs/allocation and final/reference acceptance remain open; historical
native/fuzz source pairs retain their recorded scope.

The [conditional ExternalId boundary follow-up](trust-array-authorization-contract.md)
extends the existing trust helper with three phases and eleven SDK decisions.
Exact 2/1224-character values allow; omitted and case-changed values deny,
including a last-character change at the maximum. Both boundary values also
trigger explicit deny in either statement order, while omission leaves the
unconditional direct-user grant usable. Four fresh sessions have complete distinct
credentials and public IAM/STS use; seven denials have paired SDK/raw wire checks.
All eight known role/policy/user/session reads survive each group. Expanded
candidate quota is checked before transport; fresh bounded restoration verifies
the original trust even after a failed write. The extension adds 141 calls to the
369-call helper, retaining reports and existing phases. Hidden rejected-session
allocation is supplied by the merged Core #53 component batch. The October 7
review reconciles source traceability and reviewed CLI/SDK workflows. Raw
GET/POST coverage is implemented by the transport follow-up; its review and
final native/fuzz/artifact acceptance remain open. AWS reference
and dedicated AMD64 performance remain deferred.
