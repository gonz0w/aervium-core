# M1 operation and field contract

Status: Approved, 2026-10-01; adopted by [design PR #4](https://github.com/gonz0w/bsdcloud-core/pull/4). The [implementation matrix](../../compatibility/M1-identity-probe.md) records C0 developer evidence for all 23 operations; release gates remain pending.
Requirement IDs and [test gates](TDD.md) govern every row. The pinned upstream
[model records](../../research/M1-compatibility-identity/artifacts.json) remain
authoritative for shape names, required fields and validation traits.

## Transport and common fields

Separate IAM and STS TLS listeners accept only `/`, GET and form-encoded POST.
`Action` and `Version` occur exactly once in the selected Query parameter source.
POST bodies are not merged with URL parameters; ambiguous/mixed routing fields
are rejected. Header-based `AWS4-HMAC-SHA256` is the supported authentication
mode. Service comes from listener configuration, never the supplied credential
scope. Proposed signing region is `us-east-1` for both developer endpoints.

Each success uses its modeled `ActionResponse`, optional `ActionResult`, correct
IAM/STS namespace, `ResponseMetadata/RequestId`, and UTC timestamps. Lists use
the model's `member` container, `IsTruncated`, and optional `Marker`. Errors use
Query XML `ErrorResponse/Error/{Type,Code,Message}` and `RequestId` with bounded,
escaped messages. Empty-result operations omit a result object unless required
by the modeled serializer. Request IDs also correlate response headers/audit.

Unsupported actions, versions, optional fields and unknown parameters fail
explicitly with a documented Query error. Never ignore a boundary, session
policy, MFA, tag or trust feature supplied by the caller. Proposed unsupported
action code is `InvalidAction` (400); unsupported fields use `ValidationError`
(400). These rejection conventions are restricted-surface differences subject
to the reference tests, not claims that AWS rejects the same inputs.

## Exact request subset

An asterisk marks an upstream required field. Other fields shown are supported
with upstream defaults. Every model input field absent from this table is
unsupported. Model length/pattern constraints apply before state changes.

| Operation | Supported request fields | Supported result |
|---|---|---|
| CreateUser | UserName*, Path | User |
| GetUser | UserName | User |
| ListUsers | PathPrefix, Marker, MaxItems | Users, IsTruncated, Marker |
| DeleteUser | UserName* | Empty |
| CreateAccessKey | UserName | AccessKey |
| ListAccessKeys | UserName, Marker, MaxItems | AccessKeyMetadata, IsTruncated, Marker |
| UpdateAccessKey | UserName, AccessKeyId*, Status* | Empty |
| DeleteAccessKey | UserName, AccessKeyId* | Empty |
| PutUserPolicy | UserName*, PolicyName*, PolicyDocument* | Empty |
| GetUserPolicy | UserName*, PolicyName* | UserName, PolicyName, PolicyDocument |
| ListUserPolicies | UserName*, Marker, MaxItems | PolicyNames, IsTruncated, Marker |
| DeleteUserPolicy | UserName*, PolicyName* | Empty |
| CreateRole | RoleName*, AssumeRolePolicyDocument*, Path, Description, MaxSessionDuration | Role |
| GetRole | RoleName* | Role |
| ListRoles | PathPrefix, Marker, MaxItems | Roles, IsTruncated, Marker |
| DeleteRole | RoleName* | Empty |
| UpdateAssumeRolePolicy | RoleName*, PolicyDocument* | Empty |
| PutRolePolicy | RoleName*, PolicyName*, PolicyDocument* | Empty |
| GetRolePolicy | RoleName*, PolicyName* | RoleName, PolicyName, PolicyDocument |
| ListRolePolicies | RoleName*, Marker, MaxItems | PolicyNames, IsTruncated, Marker |
| DeleteRolePolicy | RoleName*, PolicyName* | Empty |
| GetCallerIdentity | None | UserId, Account, Arn |
| AssumeRole | RoleArn*, RoleSessionName*, DurationSeconds, ExternalId | Credentials, AssumedRoleUser, PackedPolicySize |

`User` contains Path, UserName, UserId, Arn and CreateDate. `Role` contains Path,
RoleName, RoleId, Arn, CreateDate, AssumeRolePolicyDocument, MaxSessionDuration,
and Description when supplied. PermissionsBoundary, Tags, PasswordLastUsed and
RoleLastUsed are outside this subset. Metadata for keys includes UserName,
AccessKeyId, Status and CreateDate; only creation returns SecretAccessKey.
Credentials include AccessKeyId, SecretAccessKey, SessionToken and Expiration;
AssumedRoleUser includes Arn and AssumedRoleId. With session policies/tags
unsupported, PackedPolicySize is zero. Newer optional STS size/utilization/source
identity response fields are omitted, not fabricated.

For supported optional UserName fields, omission selects the authenticated IAM
user. Role-session callers must provide UserName for key operations and cannot
use omitted-UserName GetUser to masquerade as a user. Verify exact rejection
codes through the reference gate. Policy-return fields are RFC 3986 URL-encoded
JSON inside escaped XML; preserve the submitted policy text for retrieval.
[GetUserPolicy](https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetUserPolicy.html),
[GetRole](https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetRole.html).

## State and identity semantics

Names/path validation comes from the model; names are unique in the account with
case-insensitive uniqueness and preserved display case. ARNs use partition `aws`,
the configured 12-digit account and modeled IAM/STS resource forms. User/role IDs
are generated once and are never reused after delete/recreate. Access key IDs
and secrets use cryptographic randomness; role session UserId includes stable
role ID and session name. ARN formatting alone never grants ownership/access.

Duplicate user/role creation yields `EntityAlreadyExists`. Missing entities yield
`NoSuchEntity`. Deletion with remaining keys/inline policies yields `DeleteConflict`;
the caller must clean up. Two access keys per user permit rotation. Repeating
CreateAccessKey is a new allocation, not an idempotent retry; these operations
have no ClientToken and acquire no invented public idempotency parameter.

Lists use deterministic name/key order, account/action/filter-bound opaque
markers, a default page of 100 and model-constrained MaxItems (cap 1,000).
Concurrent writes may alter subsequent pages; snapshot pagination is not promised.
Malformed, foreign or mismatched markers cannot select another account's data.

## Policy grammar and authorization

Require policy Version `2012-10-17` and nonempty Statement as object or array.
Support optional Id/Sid, Effect Allow/Deny, and string/array Action. Action values
are exact IAM/STS actions, `iam:*`, `sts:*`, or `*`; action matching is case
insensitive. Identity policies require string/array Resource containing exact
supported resource ARNs or `*`. Arbitrary resource/action globs, NotAction,
NotResource, policy variables, and identity-policy Condition are unsupported.
Unknown/duplicate JSON keys and unsupported constructs reject the whole document
with `MalformedPolicyDocument`, without replacing the existing policy.

Trust policies require Principal/AWS with same-account existing user ARNs or the
configured account root ARN (strings/arrays), Action `sts:AssumeRole`, and no
Resource. Support only `StringEquals` on `sts:ExternalId` as a trust Condition;
missing ExternalId does not match. Wildcard, service/federated, cross-account and
role-session principals are rejected. Resolve user principal bindings to stable
user IDs so delete/recreate of the same ARN cannot inherit the old trust grant.

Ordinary actions: an applicable explicit deny wins, otherwise at least one
identity-policy allow is required. For AssumeRole, direct same-account user
trust can grant access without an identity allow; account-root trust also needs
the user's identity allow for the role ARN. Explicit deny in the user's identity
policy or applicable trust statement still wins. Supported role sessions use the
current role identity policies; they cannot assume another role in this slice.
GetCallerIdentity requires valid authentication but bypasses action-policy denial.
[Trust semantics](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html),
[identity exception](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html).

ListUsers/ListRoles require Resource `*`; other IAM actions use the target user
or role ARN (including name/path resolved before creation). GetCallerIdentity has
no protected resource. No action is authorized using client-supplied account or
resource text without parsing and configured-account ownership validation.

## Session and rejection limits

DurationSeconds defaults to 3,600 and accepts 900 through the role maximum;
MaxSessionDuration defaults to 3,600 and accepts 3,600–43,200. Credentials bind
the token, session key and stable role ID; an absent, wrong or expired token
fails authentication. Deactivating a user key blocks its further requests and
new assumptions but does not by itself revoke previously issued role sessions.
Deleting a role invalidates its sessions locally; this fail-closed developer
choice requires a published reference difference if AWS behavior diverges.

Error mapping uses model Query error traits for entity/conflict/limit/policy
errors. Signature, timestamp, token and authorization codes/status/order require
reference observations and SDK decoding tests; source documentation alone does
not freeze every spelling. No validation failure may partially mutate state or
disclose a credential. Default timestamp tolerance is 15 minutes in either
direction, subject to the reference boundary tests; this is not replay prevention.
