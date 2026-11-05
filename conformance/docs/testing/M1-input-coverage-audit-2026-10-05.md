# M1 supported-input coverage audit — 2026-10-05

Scope: the approved [23-operation contract](https://github.com/gonz0w/bsdcloud-core/blob/be0ad5326dc224b24007ce1f2c4879dba59177a3/docs/milestones/M1-compatibility-identity/operation-scope.md)
and [TDD sections 5 and 7](https://github.com/gonz0w/bsdcloud-core/blob/be0ad5326dc224b24007ce1f2c4879dba59177a3/docs/milestones/M1-compatibility-identity/TDD.md).
Audit baseline: reviewed Core `be0ad5326dc224b24007ce1f2c4879dba59177a3`
and Conformance `d8d66ea12a2a65db2d65abaf2c2efa1efcca37fe`.
The key-list additions below were maintainer-reviewed and merged in
[Conformance #55](https://github.com/gonz0w/bsdcloud-conformance/pull/55) at
`02cfc9aef02716b69dcf40fa649f30bb74a8682d`; their local execution is separate
from the historical native evidence. The table retains the audited baseline;
subsequent batch progress is recorded below. This audit assesses source
coverage, not normalized AWS behavior or final release acceptance.

Current reconciliation: the [October 7 readiness review](M1-readiness-review-2026-10-07.md)
maps the merged follow-ups to every supported operation/input/result and PRD
requirement. The historical table below remains unchanged. CLI/SDK workflows
are now reviewed and passing; the concrete next local gap is the complete raw
GET/POST operation inventory in [#97](https://github.com/gonz0w/bsdcloud-conformance/issues/97),
before final native/fuzz/artifact qualification. AWS reference and dedicated
performance remain deferred.

All 23 operations already have primary positive and negative SDK coverage. The
[operation inventory](M1-operation-traceability.md) records representative cases
and complete response relationships. An operation-level positive/negative pair
does not cover every supported input, omitted/empty distinction, model boundary
or preservation effect. The table separates those remaining dimensions from
already implemented behavior. No API expansion or dependency change is proposed.

## Operation-by-operation review

Sources: `internal/probe/iam.go`, `roles.go`, the five pagination helpers,
`fields.go`, `mutation_state.go`, the raw Query validators and their independent
SDK regressions. Core's `internal/identity/{store,roles}_test.go` and
`internal/queryapi/iam_test.go` provide additional component evidence; direct
store/serializer tests do not substitute for public SDK execution.

| Operation / supported inputs | Existing public SDK coverage | Concrete remaining local coverage |
| --- | --- | --- |
| CreateUser / UserName, Path | Explicit nondefault Path; omitted Path in role workflow; complete fields, case-insensitive duplicate, invalid name, unsupported field and observable rejection preservation | Authorized requests at name/path model bounds, missing required name and empty/invalid Path, with absent proposed entity and unchanged inventory |
| GetUser / UserName | Explicit case-insensitive lookup, omitted bootstrap and user, missing entity, deny, complete fields; omitted name under session rejects | Explicit empty name in official SDK; unsupported field shapes beyond current raw case |
| ListUsers / PathPrefix, Marker, MaxItems | Complete three-page walk, empty filter, omitted/maximum sizes, bounds/cursor/filter/action rejection and one controlled deletion/insertion | Additional before/after-cursor interleavings; public PathPrefix model-boundary checks |
| DeleteUser / UserName | Clean/conflicting/missing deletion, state preservation and recreation | Missing/empty/boundary name with unchanged full public inventory |
| CreateAccessKey / UserName | Explicit target and omitted authenticated user, complete creation, two-key limit and preserved inventory | Explicit empty/missing target; omitted target under role session for this operation; no hidden allocation after rejected requests |
| ListAccessKeys / UserName, Marker, MaxItems | Baseline first/final metadata pages, omitted authenticated user, omitted target under role session rejected, missing target and raw secret non-disclosure; the key-list batch adds the focused contract below | Foreign-process marker and live key mutations between pages; inactive key metadata in a paged walk |
| UpdateAccessKey / UserName, AccessKeyId, Status | Omitted disable, explicit reactivation, invalid status preserving Inactive state and authentication effects | Missing/empty/boundary key ID/status, missing target, omitted target under role session; preserved full key inventory after each rejection |
| DeleteAccessKey / UserName, AccessKeyId | Omitted delete, explicit cleanup, missing key preserving survivor and revoked credential rejection | Missing/empty/boundary key ID/name, omitted target under role session and unchanged inventory after each rejection |
| PutUserPolicy / UserName, PolicyName, PolicyDocument | Known allow/deny, exact text round trip, denied/malformed replacement preserving names/text and authorization | Policy/name model bounds and required/empty input controls, with complete before/after public state |
| GetUserPolicy / UserName, PolicyName | Exact decoded names/text and missing policy | Missing user, required/empty/boundary user/policy names |
| ListUserPolicies / UserName, Marker, MaxItems | Three complete pages, omitted/maximum size, bounds/target/action/corrupt cursor checks, empty end cursor after temporary removal and restoration | Foreign-process policy cursor; additional insertion/replacement interleavings and empty initial collection |
| DeleteUserPolicy / UserName, PolicyName | Successful and repeated missing deletion; absent policy and surviving names/text | Missing user, required/empty/boundary names with unchanged state |
| CreateRole / RoleName, AssumeRolePolicyDocument, Path, Description, MaxSessionDuration | Nondefault Path/Description/duration, explicit empty Description, omitted Description on recreation, default duration, malformed trust/duplicate/name rejection | Omitted Path through SDK; public 43,200-second maximum and 1,000-character Description boundaries; required/empty/boundary fields with preservation |
| GetRole / RoleName | Case-insensitive complete read, absent entity and denied session | Missing/empty/boundary name and raw supported-field omissions |
| ListRoles / PathPrefix, Marker, MaxItems | Complete fixed walk, empty filter, omitted/maximum size, bounds/cursor/filter/action rejection, one controlled replacement and restoration | Additional before/after-cursor interleavings; public PathPrefix boundaries |
| DeleteRole / RoleName | Conflict/clean/missing deletion, preserved fields/policies and session invalidation/recreation | Missing/empty/boundary name; surviving session/role state after invalid deletion |
| UpdateAssumeRolePolicy / RoleName, PolicyDocument | Direct/root/ExternalId/deny replacement, malformed preservation and stable-user rebinding | Required/empty/boundary fields; broader admitted trust statement/array combinations via public API |
| PutRolePolicy / RoleName, PolicyName, PolicyDocument | Allow/deny and replacement rejection, complete names/text and current-session effects | Required/empty/name/document model bounds and broader admitted policy combinations, with preservation |
| GetRolePolicy / RoleName, PolicyName | Exact names/decoded text and absent policy | Missing role; required/empty/boundary names |
| ListRolePolicies / RoleName, Marker, MaxItems | Three complete pages, omitted/maximum size, bounds/target/action/corrupt cursors, empty end cursor and restoration | Foreign-process policy cursor; additional mutation interleavings and empty initial collection |
| DeleteRolePolicy / RoleName, PolicyName | Successful/repeated deletion, live-session effect and absent-policy preservation | Missing role; required/empty/boundary names with surviving policy/session controls |
| GetCallerIdentity / no operation inputs | Bootstrap/user/session identities, complete independent fields, action-deny exception and invalid credentials | No supported operation-input gap; normalized reference behavior and final-candidate execution remain separate |
| AssumeRole / RoleArn, RoleSessionName, DurationSeconds, ExternalId | Complete eight issuance results, default/900/7,200 duration, invalid lower/role maximum, direct/root/ExternalId trust and repeated-name credentials | Public 43,200-second role/session maximum; required/empty/name/ExternalId boundaries; rejected issuance allocation checks through documented operator counters |

"Remaining" means not established by the audited primary workflow. Some
boundaries already have Core component tests, including maximum role description/
duration in `TestRoleDescriptionCopiesAndBounds`. Role-session omitted GetUser
and ListAccessKeys are covered; that does not establish the other three key
operations' omitted-target rules. Isolation currently checks foreign user/role
list cursors; common signed-marker component tests do not establish all three
remaining list families through independent fixtures. Rejection preservation
currently covers twenty-two declared direct IAM cases, not every invalid input.

## First implementation batch: key-list coverage

[Focused contract](key-pagination-contract.md), under IAM-PAGE-001, IAM-KEY-001
and M1-QUERY-001. The existing `first-key-page` now includes a read-only bounded
13-call helper against the two already allocated Active keys:

- Explicit-user first page and omitted-user final page use independent bootstrap
  and authenticated-user SDK clients, forwarding the same opaque cursor.
- Default and maximum page sizes return both complete metadata records, ordered
  by known key ID, for both explicit and omitted UserName.
- Changed target, altered/corrupt cursor, zero/1,001 sizes and wrong-action cursor
  reject with decoded ValidationError/400 metadata.
- A final full public read requires both original keys and unchanged metadata.

The existing creation and rotation-cleanup cases each add two reads requiring
empty default/maximum key collections with IsTruncated false and no Marker.
Passing execution adds 17 calls, no writes/resources, no report entries, and no
changes to credential handling, SDK pins or report schema. The original first/
last-page calls and raw secret non-disclosure case remain separate.

Independent scripted SDK tests corrupt metadata, target, order, membership,
truncation, next/final markers, negative error/status and post-rejection inventory.
They verify exact parameters and the signer used for omitted targets, enforce
request bounds and reject transport/cancellation failures. Empty-page tests
reject unexpected keys, truncation, markers and errors. The helper never performs
mutation or cleanup requests; the existing workflow/operator finalizers still
own process and fixture cleanup.

## Role boundary follow-up

The [role/default/session upper-limit batch](role-input-boundary-contract.md)
implements omitted Path/Description/duration, explicit minimum/global maximum
role duration, 1000-character Description, six adjacent invalid creations with
absence/inventory preservation, and a complete usable 43200-second session which
rejects after owned-role deletion. It adds 34 bounded calls, two role allocations
sequentially and one session, with mandatory restoration and unchanged reports.
The baseline CreateRole/AssumeRole gap rows above retain their original audit
context; these covered dimensions are removed from the remaining batch below.

## Required role/session follow-up

The [required-input batch](required-role-input-contract.md) covers omitted and
explicitly empty RoleName/AssumeRolePolicyDocument for CreateRole, RoleName for
GetRole/DeleteRole, RoleName/PolicyDocument for UpdateAssumeRolePolicy, and
RoleArn/RoleSessionName for AssumeRole. All 16 independently signed requests
must return complete ValidationError/400 envelopes and preserve the full known
role inventory/trust after each rejection. It adds 37 bounded calls, no successful
allocations and mandatory public cleanup, retaining the existing report inventory.
The original table records audit-time gaps; these covered required/empty pairs
are removed from the remaining batch below. Role-policy/user/key required inputs
and other model boundaries remain open. Hidden invalid-issuance allocations
remain a separate component/operator gate.

## Required role-policy follow-up

The [role-policy required-input batch](required-role-policy-input-contract.md)
adds omitted and explicitly empty RoleName/PolicyName/PolicyDocument for
PutRolePolicy, RoleName/PolicyName for GetRolePolicy/DeleteRolePolicy, and
RoleName for ListRolePolicies. All 16 signed requests require complete
ValidationError/400 envelopes, followed by exact original role fields, both
policy names/texts, empty peer policies and existing session access. Six initial
and independent final verification reads bound the passing helper at 124 calls,
with no successful mutation or allocation. Reports remain unchanged. The original
table retains audit-time gaps; these covered pairs join the prior five operations
and are removed from the remaining batch below.

## Required user-policy follow-up

The [user-policy required-input batch](required-user-policy-input-contract.md)
covers omitted/empty UserName/PolicyName/PolicyDocument for PutUserPolicy,
UserName/PolicyName for GetUserPolicy/DeleteUserPolicy and UserName for
ListUserPolicies. All 16 signed requests require complete ValidationError/400
wire responses. After each rejection, public reads preserve both users, the
original active key metadata, deny/read names/documents, bootstrap-admin policy
name/captured text, live user denial and usable caller identity. The passing
helper adds 179 bounded calls, including a known-name bootstrap document snapshot
and independent final verification, with no successful mutation or allocation.
Reports retain their inventory. These four operations join the nine covered
role/session operations; the original table retains audit-time gap context.

## Required user/key follow-up

The [user/key required-input batch](required-user-key-input-contract.md) covers
omitted/empty UserName for CreateUser/DeleteUser, AccessKeyId/Status for
UpdateAccessKey and AccessKeyId for DeleteAccessKey. All ten signed requests
require full ValidationError/400 wire responses and preserve users, both probe
keys, the known bootstrap key/date, read/bootstrap policy names/texts, live user
access and both probe identities. The passing helper adds 132 bounded calls,
including two known-target public snapshots and independent final verification,
with no successful mutation or allocation. Reports retain their inventory.

Across the four required-input helpers, all 29 required operation/field pairs
in the approved subset now have both omitted and explicit-empty wire negatives:
58 requests across 17 operations. The six other operations have no required
operation inputs in this subset. Action/Version, unsupported fields, optional
empty values, other model bounds and combinations are separate. The original
operation table retains audit-time gaps; this follow-up closes only its required
omission/empty portion.

## Prioritized remaining batches

The [session key target follow-up](session-key-target-contract.md) adds omitted
and empty optional UserName rejections for all four key operations under the
existing role session. A temporary exact-user grant and one extra key establish
explicit-target creation, disable/reactivate/delete and authentication effects,
with full original key/role/policy/session preservation and public restoration.
This closes the original table's three missing omitted-session key-operation
checks; optional targets under other principals and other model bounds remain.

The [optional IAM user target follow-up](optional-user-key-target-contract.md)
adds explicit empty and missing targets for GetUser and all four key operations
under bootstrap and ordinary-user credentials: twenty signed rejections, full
user/key/policy preservation and usable original authentication, without successful
mutation/allocation. Required omission/empty requests retain their own inventory.
This closes the original table's optional empty/missing user-target behavior
gaps under these IAM callers. Name/path/key-ID bounds, other combinations and
normalized reference ordering remain separate.

The [key ID/status boundary follow-up](access-key-input-boundary-contract.md)
adds sixteen signed Update/Delete controls: adjacent 15/129-character and
invalid-character IDs reject, admitted absent 16/128-character IDs reach lookup,
and four invalid status spellings preserve both Active keys. Full known users,
keys, policies and live probe identities survive each response and independent
final verification. The batch has no successful allocation/mutation. Other
name/path/policy/session bounds and broader combinations remain separate.

The [existing-user name follow-up](existing-user-name-boundary-contract.md)
adds 53 signed controls for all ten existing-name operations and CreateUser,
with complete state/authentication preservation. It exposes and regresses Core's
blanket 64-character validation: existing-name inputs instead admit 65–128, while
creation remains capped at 64. Companion Core component tests also cover one/64
creation, all allowed punctuation and malformed/empty names. Remaining public
positive name/path boundaries and other combinations are still separate work.

The [user creation/path follow-up](user-create-path-boundary-contract.md)
adds public one/64-character creation, omitted/explicit root paths, 512-character
path/ARN preservation, fresh identities, five positive ListUsers prefixes and
twenty invalid name/path/prefix controls. Cleanup owns only two proven absent
names and restores the original inventory even after failure/cancellation.
This covers the corresponding user-path/prefix boundaries; role paths/prefixes,
other name/policy/session bounds and broader combinations remain open.

The [role creation/path follow-up](role-create-path-boundary-contract.md)
adds the corresponding public one/64-name creation, root/512-character paths,
fresh IDs, exact trust/default fields, five positive ListRoles prefixes and
twenty rejected name/path/prefix inputs with complete original-role preservation.
Cleanup owns only two proven absent names and restores originals after failures
or cancellation. This covers the audited role-creation/path/prefix boundaries;
name references on other operations, policy/session inputs and broader
combinations remain separate.

The [role-name reference follow-up](role-name-reference-boundary-contract.md)
adds 98 signed controls across all seven remaining RoleName operations under
bootstrap and the existing session. Absent one/64-character names are admitted;
65 characters, empty, space, disallowed punctuation and non-ASCII reject under
both callers. Complete roles/trust, original policies, empty peer policies and
live session access survive each response and independent final verification.
The 698-call helper performs no successful mutation/allocation. Together with
creation/path coverage, these close the scoped RoleName model-boundary batch;
policy/session inputs, broader combinations and reference ordering remain open.

The [role inline-policy name follow-up](role-policy-name-boundary-contract.md)
adds successful one/128-character put/get/list/delete lifecycles and forty signed
Put/Get/Delete controls. Invalid forms reject under both callers; admitted absent
names reach administrator lookup or session authorization. Two proven-absent
temporary policies duplicate existing permission and are removed sequentially.
Complete original roles/policies and session access survive every control and
fresh bounded cleanup. The composed 342-call batch closes this role-policy name
dimension; user-policy names, document/session inputs and other combinations stay
open, with unchanged reports and no historical acceptance extension.

The [user inline-policy name follow-up](user-policy-name-boundary-contract.md)
adds the corresponding successful one/128-character lifecycles and forty signed
controls under bootstrap and ordinary-user keys. Two proven-absent temporary
policies duplicate existing permission and are removed sequentially. Complete
users, three original keys, original read/bootstrap-admin policies and both
probe identities survive every control and fresh bounded cleanup. The composed
538-call batch closes this user-policy name dimension; document/session inputs,
broader combinations and reference ordering remain open. Earlier helper request
inventories and report schemas remain unchanged.

The [user policy-document follow-up](user-policy-document-input-contract.md)
adds allowed whitespace/Latin-1 metadata, escaped Unicode, the 131,072-character
maximum (distinct from UTF-8 bytes), and seven malformed documents with rejected
existing-policy replacement/new-policy creation under two callers: 28 controls.
Three sequential temporary policies duplicate existing permissions and require
exact text/inventory restoration, full user/key preservation and both identities.
This closes these local user-document character/length checks; role/trust
documents, aggregate quota edges, broader grammar/combinations and reference
ordering remain open. Passing execution adds 427 calls with unchanged reports.

The [role policy-document follow-up](role-policy-document-input-contract.md)
adds the corresponding three exact-text character/length lifecycles and 28 signed
controls under bootstrap and the actual issued session. One proven-absent name
is reused sequentially; complete roles/trusts, original policies, empty peer
policies and live session access survive every response and fresh bounded cleanup.
This closes these local role inline-document checks with 271 additional calls;
trust documents, aggregate quota edges, broader grammar/combinations and reference
ordering remain open. Earlier helper inventories and reports stay unchanged.

The [role creation trust-document follow-up](create-role-trust-document-contract.md)
adds three exact-text whitespace/Latin-1/escaped-Unicode/model-maximum creations
and fourteen signed malformed-document controls under bootstrap/session. One
proven-absent name is reused sequentially with fresh IDs, empty temporary policies,
complete original roles/trusts/policies and live session preservation. The composed
193-call batch closes this local creation character/length dimension; trust
replacement, quota edges, broader grammar and reference ordering remain open.
Earlier helper request inventories and report schemas remain unchanged.

The [trust replacement document follow-up](update-trust-document-contract.md)
adds three exact-text whitespace/Latin-1/escaped-Unicode/model-maximum replacements
and 28 signed reader/absent-target controls under bootstrap/session. Complete
roles, policies and live session access survive each response. Intentional
successful writes restore the independently supplied original trust; rejected
writes use read-only preservation checks. Fresh bounded finalization retains
failures and the existing report/resource inventories. The composed 263-call
batch closes this local replacement character/length dimension; aggregate quotas,
broader grammar, session inputs and reference ordering remain open.

The [user aggregate-policy quota follow-up](user-policy-quota-contract.md)
adds 2,047/2,048-character admission, aggregate 2,049 creation/replacement rejection,
replacement accounting, whitespace exclusion and capacity recovery after deletion.
Six signed bootstrap/user controls preserve complete users, keys, original and
temporary policy texts/inventories and both probe identities. Two independently
proven-absent names are owned with fresh bounded cleanup and no original repair.
The 182-call batch preserves reports and earlier helper bounds. Role/trust quota
edges, local count limits, broader grammar and reference observations remain open.

The [role aggregate-policy quota follow-up](role-policy-quota-contract.md)
adds 10,239/10,240-character admission, 10,241 aggregate creation/replacement
rejection, replacement accounting, whitespace exclusion and capacity release.
Six signed bootstrap/session controls preserve both complete roles/trusts,
original and temporary policy texts/inventories and live session GetRole.
Fresh bounded cleanup owns only two proven-absent names and preserves failures.
The 120-call batch follows the existing 271 document calls without changing
reports or earlier helper bounds. Trust quotas, local count limits, broader
grammar and reference observations remain open. Focused CI replaces a duplicate
full local run under the merged verification policy.

The [trust replacement quota follow-up](update-trust-quota-contract.md) adds
2,047/2,048-character admission, repeated maximum replacement, whitespace
preservation and 2,049-character rejection. Six signed controls distinguish
bootstrap quota/absent-target errors from session authorization while preserving
complete known roles, original policy texts and live session access. Fresh bounded
restoration attempts verification even after a lost/failed restoration. The
83-call addition preserves reports and earlier helper plans; creation quota,
local count caps, grammar/session inputs and final/reference acceptance remain
open. Focused CI validates this leaf without repeating full local quality.

The [trust creation quota follow-up](create-trust-quota-contract.md) adds public
2,047/2,048-character creation, outer-whitespace preservation, fresh IDs/defaults,
and four signed absent-overflow/duplicate-name controls. Every response preserves
complete original/temporary roles, original policies and live session access.
Cleanup owns only one proven-absent fixed name and attempts all removal/absence/
verification stages after failure or cancellation. The additional 100 calls keep
reports and earlier plans unchanged. Default trust quota creation/replacement
boundaries are now checked locally; adjustable quotas and AWS reference remain
separate, with local count caps, broader grammar/session/cursor inputs and final
acceptance still open.

The [local user policy-count follow-up](user-policy-count-contract.md) adds
ten-slot fill, same/whitespace replacement, signed count/grammar/authorization
ordering and successful reclamation after deletion. The original five-action
policy remains exact; compact temporary denies fit even an eleventh policy
within the character quota, isolating the local count cap. Complete users, all
three keys, policies and both probe identities survive. Fresh bounded cleanup
attempts all ten owned names before original verification. The 356-call addition
preserves reports and earlier plans; role count, broader grammar/session/cursor
inputs and final/reference acceptance remain open.

1. Rejected issuance allocation checks — local component coverage complete.
   Required omission/empty pairs and the documented name/ExternalId/duration/ARN
   boundary controls are covered. Public state preservation cannot prove hidden
   session non-allocation; use the approved component/operator counters for that
   acceptance gate. [Core #53](https://github.com/gonz0w/bsdcloud-core/pull/53),
   maintainer-merged at `34a0f0635980f5dd1a2b07cf21cf7cf5d189d3fc`, now checks
   66 rejected input/authorization/quota/commit outcomes with literal allocation
   counters, empty results and preserved credential bindings. Its
   [component contract](https://github.com/gonz0w/bsdcloud-core/blob/34a0f0635980f5dd1a2b07cf21cf7cf5d189d3fc/docs/testing/M1-rejected-session-allocation.md)
   records admission/sweep and successful reclamation controls. This closes the
   local hidden-allocation dimension without extending historical native/fuzz
   evidence. Conditional ExternalId boundary matching is now covered by
   the [trust authorization follow-up](trust-array-authorization-contract.md).
   Client-side validation is not server execution evidence.
2. Complete field/input traceability and CLI artifact review/workflows. An
   operation inventory cannot close outstanding input combinations or the CLI
   distribution review in Conformance #15/#21. The
   [isolated CLI-use proposal](../engineering/awscli-isolated-use-review.md)
   records retained risks and mandatory execution controls; it has no CLI pass.
3. Select the intentional reviewed candidate pair after code batches, then run
   full local FreeBSD/OpenBSD SDK/operator and eleven-target extended fuzz checks.
   Record exact source/tool/corpus/report hashes once at that meaningful boundary.

The latest historical native evidence remains the policy-pagination pair. This
change has local ordinary/race and SDK/operator validation only; it has no new
native or extended-fuzz acceptance claim. AWS reference and dedicated amd64
performance remain deferred by the maintainer. No AWS/CLI execution, product
changes, infrastructure provisioning, M1 closure or C1/C2 claim is implied.

The [local role policy-count follow-up](role-policy-count-contract.md) adds
251 public calls for ten-slot fill, same/whitespace replacement, four signed
count/grammar/authorization controls and reclaimed capacity. Proposed eleventh
policy text fits the aggregate quota. Complete roles/trusts, both originals,
exact temporary policies and usable session GetRole survive after every control.
Fresh bounded cleanup attempts all eighteen Delete/Get stages for nine
proven-absent fixed names and the original baseline despite earlier failure.
Existing role document/quota plans and ordered report inventories stay unchanged.
Both local user/role count caps now have public coverage; broader grammar,
session/cursor inputs and final/reference acceptance remain open.

The [role policy-grammar follow-up](role-policy-grammar-contract.md) adds five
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

The [user policy-grammar follow-up](user-policy-grammar-contract.md) adds four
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

The [trust replacement grammar follow-up](update-trust-grammar-contract.md) adds
five admitted metadata/Action/Principal/Statement/ExternalId array forms and
27 malformed replacements under bootstrap/the actual session. Candidates fit the
trust quota; original direct-user authority is preserved or narrowed. Six public
reads after each response require complete roles/trusts, both original policies,
empty peer policies and usable session access. Fresh bounded finalization restores
only the independently supplied original reader trust and verifies original state
even after a failed restoration write. The 426-call addition leaves reports and
prior helper plans unchanged. Creation grammar, independently observed array/
condition authorization, session/cursor inputs and final/reference acceptance stay open.

The [trust creation grammar follow-up](create-trust-grammar-contract.md) adds five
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

The [trust array authorization follow-up](trust-array-authorization-contract.md)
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

The [user array authorization follow-up](user-array-authorization-contract.md)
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

The [role-session array authorization follow-up](role-array-authorization-contract.md)
replace both known policy grants before independent Action/Resource decisions.
Seventeen complete SDK reads allow; nineteen paired SDK/raw decisions deny,
forwarding the actual retained session token. Complete roles/trusts, both exact
current policies, empty peer policies and STS identity survive each response.
Fresh bounded restoration attempts both original puts and verifies original
state/access despite earlier cleanup failure. The 350-call addition preserves
report entries and allocates no resources or sessions.
Session/cursor inputs and final/reference acceptance remain open.

The [session input boundary follow-up](session-input-boundary-contract.md)
add three complete usable session controls and 32 signed wire rejections for
name/ExternalId bounds, duration representations/local limits and malformed or
admitted absent role ARNs. Eleven public baseline reads preserve known roles,
policies, source user/key and source/retained identities after every group.
Fresh bounded final verification adds no repair writes; outer role/process
teardown owns the issued sessions. The 448-call addition keeps reports unchanged.
Conditional boundary combinations, hidden issuance allocation, cursor inputs
and final/reference acceptance remain separate.

The [user-policy cursor mutation follow-up](user-policy-mutation-contract.md)
reuses opaque cursors across unseen deletion/reinsertion, emitted-name deletion,
reinsertion before the cursor and an empty final page. Complete users, keys,
original/bootstrap policies and source identity survive each group. Fresh bounded
cleanup owns only two independently proven-absent temporary names. The 190-call
addition preserves existing report entries and allocates no user/key/role/session.
Foreign key/user-policy/role-policy cursors, key and role-policy mutation walks
and final/reference acceptance remain open.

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
The foreign cursor dimension is covered by the follow-up below. Remaining session
inputs/allocation and final/reference acceptance remain open; historical
native/fuzz source pairs retain their scope.

The [foreign cursor isolation follow-up](foreign-cursor-isolation-contract.md)
adds foreign key/user-policy/role-policy markers in both directions for independent
same-account and different-account fixtures with identical target/policy names.
Each rejection preserves both fixtures; own continuations return the known final
member. Fresh bounded cleanup removes only validated extra keys and proven-absent
temporary policy names, then requires both original baselines and identities.
Lost/malformed unknown allocations retain failure and belong to process teardown.
The 370-call addition per pair preserves the 181 isolation report entries.
Together with existing foreign ListUsers/ListRoles cases, all five scoped list
families now have local cross-process cursor coverage. The audited table above
retains its original context. Conditional session combinations, hidden rejected
issuance allocation and final/native/reference acceptance remain separate.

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
allocation is covered locally by the merged Core #53 component batch above.
The October 7 review above reconciles source traceability and the reviewed
CLI/SDK workflows. Raw GET/POST coverage and final native/fuzz/artifact acceptance
remain open; AWS reference and dedicated AMD64 performance remain deferred.

The [raw GET/POST follow-up](raw-query-transport-contract.md) now requires all
23 operations in each method with paired negative controls, complete public
state/identity preservation and bounded cleanup. It retains the 180/788 report
inventories; source-bound local execution and final qualification remain distinct.
