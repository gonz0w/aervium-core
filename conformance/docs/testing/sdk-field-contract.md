# M1 SDK response field checks

Approved scope: [Core M1 operation contract](https://github.com/gonz0w/aervium-core/blob/main/docs/milestones/M1-compatibility-identity/operation-scope.md)
and TDD sections 3 and 7, adopted in Core PR #4. This focused traceability record
covers user, role, key, policy and session responses. The [23-operation inventory](M1-operation-traceability.md)
now maps each operation to positive/negative cases and identifies remaining
field/reference acceptance gaps.

The [October 7 readiness review](M1-readiness-review-2026-10-07.md) maps every
supported input/result and PRD requirement to the merged contracts. It separates
source coverage from execution provenance. The subsequent [raw transport
contract](raw-query-transport-contract.md) covers all 23 operations in each method
with paired negatives and complete field/state observations before final qualification.

The probe compares decoded public fields through the pinned official SDK.
Create responses establish generated IDs/timestamps in memory. Reads and lists
must preserve those fields along with names, paths and ARNs. Matching an ID alone
cannot accept a corrupted response. Reports retain existing stable IDs, names
and booleans; generated values and credentials stay in memory. Case counts and
report schema are unchanged.

| Operation / case | Stable family | Expected decoded fields and relationships |
| --- | --- | --- |
| CreateUser / `create-user-fields` | IAM-USER-001 | Submitted UserName/Path, configured-account Arn, nonempty UserId, nonzero UTC CreateDate; no boundary, tags or PasswordLastUsed value |
| GetUser / `case-insensitive-read-stable-id` | IAM-ID-001 | All five User fields equal creation despite differently cased lookup; unsupported decoded fields absent |
| ListUsers / `filtered-user-list` | IAM-PAGE-001 | Original single-result check plus three one-item pages in known name order; complete fields equal creation, next/final marker states, omitted/maximum size, empty filter, live ordered pages after controlled deletion/insertion and restored baseline; [focused pagination contract](user-pagination-contract.md) |
| CreateAccessKey / `create-user-key`, `omitted-name-second-key-rotation` | IAM-KEY-001 | Selected UserName, 20-character developer key ID, 40-character secret, Active status, nonzero UTC CreateDate |
| ListAccessKeys / `omitted-name-list-keys` | IAM-KEY-001 | UserName, AccessKeyId, Status, CreateDate equal creation; one item, IsTruncated false, no Marker; separate raw list check covers secret non-disclosure |
| CreateRole / `role-fields-and-encoded-trust` | IAM-ROLE-001 | Submitted RoleName/Path/Description/MaxSessionDuration, configured-account Arn, nonempty RoleId, nonzero UTC CreateDate, decoded trust text; no boundary, tags or RoleLastUsed |
| GetRole / `case-insensitive-role-stable-id` | IAM-ID-001 | All supported Role fields equal creation, including Description presence/value, duration and trust; unsupported decoded fields absent |
| ListRoles / `first-role-page`, `last-role-page` | IAM-PAGE-001 | Original two-role first/final checks plus three known roles across first/next/final pages, complete fields and distinct markers, omitted/maximum size, empty filter, cursor bindings, controlled replacement between pages and public restoration; [focused role pagination contract](role-pagination-contract.md) |
| GetRolePolicy / `encoded-role-policy-roundtrip` | IAM-ROLE-001 | RoleName and PolicyName equal request; URL decoding succeeds and preserves submitted text exactly |
| GetUserPolicy / `encoded-policy-roundtrip` | IAM-USER-001 | UserName/PolicyName equal request; URL decoding succeeds and preserves submitted text exactly |
| ListUserPolicies / `first-policy-page`, `last-policy-page` | IAM-PAGE-001 | Original deny/read pages plus three known names across first/next/final pages, distinct opaque markers, omitted/maximum sizes, cursor/size rejection, empty end page after temporary removal and complete original name/document restoration; [focused policy contract](user-policy-pagination-contract.md) |
| ListRolePolicies / `first-role-policy-page`, `last-role-policy-page` | IAM-PAGE-001 | Original read/second pages plus three known names across first/next/final pages, distinct opaque markers, omitted/maximum sizes, cursor/size rejection, empty end page after temporary removal and complete original name/document restoration; [focused role policy contract](role-policy-pagination-contract.md) |
| ListAccessKeys / `first-key-page`, `last-key-page` | IAM-PAGE-001 | Both known keys in ID order; complete metadata equals creation, correct next/final marker state; explicit/omitted target, default/maximum sizes and cursor/size rejection with preserved inventory; [focused key contract](key-pagination-contract.md) |
| GetCallerIdentity / `created-user-identity` | STS-IDENTITY-001 | UserId/Arn equal created user; Account equals configured account |
| AssumeRole / all eight successful primary calls | STS-TRUST-001 / STS-SESSION-001 / IAM-ID-001 / IAM-POLICY-002 | Complete credential shape, requested/default lifetime within the recorded call interval, known RoleId plus requested session name, configured-account STS Arn, present zero PackedPolicySize and absent unsupported extensions; repeated names have distinct key IDs, secrets and tokens; [session result contract](session-result-contract.md) |

## Lifecycle reads and recreation

The following thirteen existing cases now require complete decoded result values,
in addition to their existing authorization, key lifecycle or recreation effect.
No SDK calls, resources, case names or report entries are added.

| Existing cases | Expected decoded values |
| --- | --- |
| `exact-resource-allow`, `previous-policy-preserved`, `reactivated-key-works` | All five User fields equal the original creation, including name/path/Arn/date; unsupported decoded fields absent |
| `session-current-policy-allow`, `failed-role-policy-preserved`, `removed-deny-affects-live-session` | All supported Role fields equal creation, including immutable ID, name/path/Arn/date, duration, Description and original submitted trust; these reads precede the workflow's legitimate trust replacements |
| `explicit-user-role-operation` | The role-session client's explicit GetUser returns all original User fields, rather than merely an error-free result |
| `get-caller-bypasses-policy-deny` | Account equals configuration; UserId/Arn equal the independently created user despite action-policy deny |
| `session-identity-bypasses-action-deny`, `source-deactivation-keeps-issued-session` | Account, UserId and Arn equal independently configured account/known role ID/submitted session name, despite role action deny or source-key deactivation |
| `recreate-user-new-id`, `recreate-trusted-user-new-id` | Complete creation fields/defaults, fresh nonempty UserId, original Arn; the role workflow's omitted Path defaults to /, while the user workflow preserves its submitted run path |
| `recreated-user-key` | Complete selected-user key fields, developer ID/secret lengths, Active status and nonzero UTC CreateDate |

`callerIdentityFields` is shared by all six successful primary SDK identity
calls. The existing bootstrap, created-user and initial-session checks retain
their complete expectations. Session UserId/Arn are constructed from known role
creation and submitted name, rather than copied from the issuance result; the
[session result predicate](session-result-contract.md) independently checks that
issuance. Generated values remain in memory and reports publish booleans.

Key lengths describe this developer implementation, not a universal AWS format.
SDK absence checks cannot distinguish an absent element from every possible
empty wire representation. Raw XML namespace, request-ID, unsupported input and
secret non-disclosure checks remain separate. These comparisons do not prove
wire grammar, authentication/error ordering or live AWS equivalence.

The [success-envelope/default contract](query-success-contract.md) adds wire
validation before SDK decoding, complete bootstrap/role default checks, UTC
expiration and absent optional STS response fields. Existing cases/counts remain.

The [rejected-mutation state contract](rejected-mutation-state.md) records twenty-two
existing negative cases whose known fields, current key statuses and policy
names/text must survive immediate public re-reads. Error matching alone cannot
accept a changed or incomplete result.

The [role boundary contract](role-input-boundary-contract.md) adds a temporary
omitted-field default role and a recreated 43200-second role with a complete
1000-character Description. Every field survives public reads; six rejected
creations preserve the complete original inventory. One extra 43200-second
session authenticates the known identity and rejects after owned-role deletion.
The existing default-role and modeled-session cases require the full helper;
its cleanup restores the original roles without changing report inventories.

## Regression and execution

`internal/probe/fields_test.go` corrupts individual names, paths, IDs, ARNs,
timestamps, role duration/description/trust, policy name/text and key metadata.
It covers missing and unsupported decoded fields and invalid policy encoding.
Additional regressions reject wrong policy names, key metadata/order, truncated
flags and missing or unexpected next/final markers. The ListUsers regressions
also verify exact pinned SDK cursor forwarding, bounded traversal and public
cleanup after malformed or rejected intermediate responses. Controlled writes
between pages must remove the deleted user, include its distinct-ID replacement,
preserve surviving fields and end with matching fresh current state.
A correct ID cannot mask a different name, path or policy name. Missing, zero
and non-UTC dates reject. Optional role Description absence remains valid when
the create response also omits it.

The [session result regressions](session-result-contract.md) reject corrupt
credential fields, role/session/account relationships, lifetime boundaries,
optional extensions and reuse of any credential component across issuances.

Additional user-creation regressions reject missing/corrupt name/path/Arn/ID/date
and unsupported extensions. Identity regressions separately corrupt Account,
UserId and Arn for synthetic bootstrap, user and role-session objects; a valid
field cannot mask another missing or mismatched one. Existing user/role/key field
regressions cover the predicates reused by the thirteen lifecycle cases.

```sh
sh tools/go.sh test -race ./internal/probe -run 'Test(User.*Field|RoleField|AccessKeyField|CallerIdentityField|RolePolicyField|CreateDate)' -count=1
make go-build
python3 tools/run-local-probe.py --roles --diagnostics --server /absolute/reviewed/aervium-dev
```

The real-process run uses loopback TLS, explicit CA, one-attempt SDK requests,
public cleanup, shutdown/fixture removal and private audit checks. Its combined
180 cases remain distinct from reset, isolation, recovery, startup, upgrade and
performance reports. The [role pagination native refresh](native-bsd.md#verified-role-pagination-refresh--2026-10-04)
executes these predicates at merged Core `1ff4247b8d06eb053ca4f219c3c38b3093bb6fbc`
and Conformance `a677ede911714f4c3fda63d10e07e38cd91aee30`, with all 180 cases
passing on both BSDs. Older historical runs do not execute these new predicates;
this checkpoint does not extend to later documentation or release revisions.

Release work still requires maintainer review of the raw transport follow-up,
normalized expected/observed reference outcomes, exact final-candidate native
and workflow qualification and other approved gates. Field/input source mapping
and reviewed local CLI/SDK evidence are reconciled in the readiness review above.
On 2026-10-04 the maintainer deferred
the dedicated amd64 performance measurement until a VM is available. That
scheduling decision leaves M1-PERF-001 open with its existing budget.

The [ListRoles pagination expansion](role-pagination-contract.md) passes locally
against reviewed Core `0137468f4a56f9211c1483d718c1c1aa7547143b`, including a
controlled unseen-role deletion/replacement with preserved surviving fields. The native
refresh above executes both role helpers at its exact merged pair; final-candidate native
acceptance remains open. AWS reference testing is also deferred by the maintainer.

The [policy pagination native refresh](native-bsd.md#verified-policy-pagination-refresh--2026-10-05)
executes both ListUserPolicies and ListRolePolicies helpers and their independent
regressions at merged Core `9b5107ae0b720be6ab0f8667676220c711493b22` and
Conformance `39018882f5aeb9f930d7d08d739784d00a42f57c`. All 180 primary and
all 788 separate SDK/operator cases pass on both BSDs, including public restoration
and private audit checks. Historical sources and final-candidate gates remain separate.
