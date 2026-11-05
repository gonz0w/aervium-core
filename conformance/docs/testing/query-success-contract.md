# M1 success-envelope and default-field checks

Approved scope: [Core M1 operation contract](https://github.com/gonz0w/aervium-core/blob/b8edb5de9849b9834b2b602428dcf5fed5d842d8/docs/milestones/M1-compatibility-identity/operation-scope.md)
and TDD sections 7 and 17. `querySuccessEnvelope` independently checks successful
Query XML for all 23 scoped operations, using only Go's standard XML decoder.
It imports no Core types or serializers. Existing SDK relationships and public
state-effect assertions remain separate checks of the decoded values.

## Wire contract

A successful response must have HTTP 200, the configured listener's IAM or STS
namespace on every element, the exact ActionResponse root, and exactly one
ResponseMetadata containing exactly one RequestId. The ID must be 32 hexadecimal
characters and equal the single X-Amzn-Requestid header. Result-bearing operations
require exactly one ActionResult; the nine empty-result operations forbid it.
Every required field/container must appear once. Only collection `member`
elements may repeat, and unknown/duplicate fields or nested leaf content reject.

| Operations | Required result structure |
| --- | --- |
| CreateUser, GetUser | User with Path, UserName, UserId, Arn, CreateDate |
| ListUsers | Users/member with the same User fields; IsTruncated and conditional Marker |
| CreateRole, GetRole | Role with Path, RoleName, RoleId, Arn, CreateDate, AssumeRolePolicyDocument, MaxSessionDuration; optional Description |
| ListRoles | Roles/member with the same Role fields; IsTruncated and conditional Marker |
| CreateAccessKey | AccessKey with UserName, AccessKeyId, Status, CreateDate, SecretAccessKey |
| ListAccessKeys | AccessKeyMetadata/member with UserName, AccessKeyId, Status, CreateDate; IsTruncated and conditional Marker; SecretAccessKey forbidden |
| GetUserPolicy, GetRolePolicy | UserName or RoleName, PolicyName, PolicyDocument |
| ListUserPolicies, ListRolePolicies | PolicyNames/member; IsTruncated and conditional Marker |
| GetCallerIdentity | UserId, Account, Arn |
| AssumeRole | Credentials/{AccessKeyId,SecretAccessKey,SessionToken,Expiration}, AssumedRoleUser/{Arn,AssumedRoleId}, PackedPolicySize |
| DeleteUser, UpdateAccessKey, DeleteAccessKey, PutUserPolicy, DeleteUserPolicy, DeleteRole, UpdateAssumeRolePolicy, PutRolePolicy, DeleteRolePolicy | No ActionResult; ResponseMetadata only |

Leaf values are nonblank except optional Description, which permits explicit
empty text. Collection containers permit zero members. IsTruncated is literal
true/false; true requires a nonempty Marker, false requires its absence. Dates
and expiration parse as nonzero RFC 3339 timestamps ending in UTC Z. Key Status
is Active/Inactive, Account has twelve decimal digits, MaxSessionDuration is a
canonical decimal integer in 3600–43200, and PackedPolicySize is literal zero.
Other nonblank value formats and relationships remain the SDK field predicates'
responsibility; this parser does not independently validate every ARN/name,
policy grammar or credential format. Unsupported User/Role/STS response fields
are excluded, including newer STS size/utilization/SourceIdentity fields.

XML namespace prefixes, namespace declarations, comments and XML whitespace are
supported. Multiple roots, mixed container text, unexpected attributes, DTDs,
unrelated processing instructions, malformed declarations and non-whitespace
outside the root reject. An optional XML declaration must begin at byte zero and
satisfy the existing XML 1.0/UTF-8 declaration validator. The parser bounds bodies
at 1 MiB, nesting at five elements, token processing below 65,536 tokens and
repeated members at 1,000 per container. These are harness admission limits,
not new Core quotas or general AWS response-size/serialization guarantees.

## Integration and data handling

`newSuccessClient` opts the three primary Run/RunIAM/RunRoles SDK clients into
wire validation. The public pinned SDK operation-name context supplies Action;
the fixture's TLS authority supplies service. No credential scope or response
root chooses the expected service/operation. The transport reads and closes the
bounded response, validates it and restores identical bytes for normal official
SDK decoding. Invalid successes become a fixed error without response text.
Negative HTTP responses continue through the existing SDK error checks.

Thus every observed successful official SDK response in the primary lifecycle,
including public cleanup and empty mutations, must pass the wire guard before
its existing case can pass. Existing raw IAM correlation checks now use the same
complete success validator; the raw signed STS identity success also requires it.
Raw helpers reject multiple request-ID headers. The shared raw correlation helper
also strengthens recovery's withheld-commit boundary. Its partial-user fixture
is now an explicit rejection regression.

Ordinary operator and performance clients retain their existing transport.
`TestSuccessEnvelopeSDKTransport` uses a local TLS fixture and the real pinned
SDK to prove that an extra XML field ignored by ordinary SDK decoding rejects
through the opt-in guard. It also checks malformed shapes, wrong success status,
duplicate headers, response bounds and restoration for successful decoding.
Generated values, credential responses and raw XML remain in memory; case IDs,
names, counts and report schema remain unchanged.

## Default and optional fields

| Existing case | Added field/default assertions |
| --- | --- |
| omitted-name-bootstrap | Complete bootstrap User fields with Path / and configured account, in addition to immutable fixture ID |
| create-trusted-user | Complete CreateUser fields with omitted Path default / |
| create-user-key (role workflow) | Complete key creation fields, selected user, developer ID/secret lengths, status and UTC creation date |
| default-role-fields | Complete Role fields with default duration 3600 and explicitly empty Description |
| recreated-role-new-id | Complete Role fields with default duration 3600 and omitted Description; stable Arn, fresh ID |
| modeled-session-credentials | Nonzero UTC decoded expiration and absent optional SessionTokenSize, SessionTokenUtilization and SourceIdentity, alongside existing identity/credential/lifetime assertions |

`TestRoleDefaultFieldRegressions` distinguishes omitted and explicit empty
Description and rejects corrupt default fields. The wire validator separately
requires UTC Z serialization and omitted unsupported extensions for every guarded
AssumeRole success, including duration/ExternalId scenarios.

The [session result contract](session-result-contract.md) now applies complete
decoded field relationships to all eight successful primary AssumeRole calls.
Expiration matches the default/requested duration within the client-observed
call interval, allowing whole-second wire rounding. Known role/session/account
relationships, zero packed size, optional omissions and distinct key/secret/token
on repeated issuance are required alongside the independent wire guard.

## Regression, fuzz and acceptance

Independent synthetic fixtures cover all 23 shapes. Tests remove/duplicate every
required scalar in those fixtures and mutate namespace, metadata, framing,
containers, dates, duration, pagination, extensions and empty results. They also
cover optional Description, empty collections and the member bound.
`FuzzQuerySuccessEnvelope` mutates action/body pairs and requires every accepted
body to retain listener/action/status/request-ID bindings. It has 23 valid
operation seeds plus malformed XML, with no Core imports or network calls.

`make go-quality` adds a 30-second/four-worker run of this eleventh inventory
target. Historical nine-target and later single-error-target evidence remain
unchanged and do not cover the new parser. The new [ten-minute checkpoint](https://github.com/gonz0w/aervium-core/blob/df6cebbfa4a674c0010f3552fa15055dd537ceeb/docs/testing/M1-query-success-fuzz-evidence-2026-10-04.md)
passed on merged Conformance `a293d412956522c79a4196cf4a3ad1faa7af7878` with
38,168,821 executions and independent source/toolchain/corpus verification.
Aggregate evidence was maintainer-reviewed/merged in [Core PR #31](https://github.com/gonz0w/aervium-core/pull/31)
at `a8d8ec02f6576d7ded1bc9e40689e7851cd03ac1`;
the historical record stays separate from the [current eleven-target refresh](https://github.com/gonz0w/aervium-core/blob/665e5ba7b1e245acb0726f2f3ad7fc5213d377fa/docs/testing/M1-release-fuzz-evidence-2026-10-04.md).
That full run passes at Core `092dba2335546c77ce75a62ce6f4d1b39938e369` and
Conformance `8cc2213896d5d96a7db543d47d3634712491eae9`, with this success target
completing 32,214,787 executions and 605 mutation seconds. All eleven targets
pass, with independent source/toolchain/duration/log/corpus checks. Aggregate
evidence awaits maintainer review; intentional final release-candidate native
and fuzz acceptance remains separate.

```sh
sh tools/go.sh test -race ./internal/probe -run '^(TestQuerySuccess|TestSuccessEnvelope|TestRoleDefault|TestWithholding)' -count=1
sh tools/go.sh test ./internal/probe -run '^$' -fuzz '^FuzzQuerySuccessEnvelope$' -fuzztime=30s -parallel=4
make go-build
python3 tools/run-local-probe.py --roles --diagnostics --server /absolute/reviewed/aervium-dev
```

The combined workload remains 180 SDK/operator/audit cases, with separate 60
reset, 181 isolation and 77 recovery assertions. All success validation here is
current-developer evidence. The [pagination checks](user-pagination-contract.md)
include one controlled deletion/insertion between ListUsers pages. Remaining
input/default combinations, additional mutation interleavings, preservation
beyond the [twenty-two focused rejection cases](rejected-mutation-state.md), normalized AWS/reference
observations, CLI/dependency/workflows, final native execution, fuzz and release
artifact review remain separate. The amd64 performance measurement stays deferred
at the maintainer's request, with its existing budget unchanged. M1 and C1/C2
release acceptance remain open.
