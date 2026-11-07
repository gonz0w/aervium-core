# Existing-user name input boundaries

Approved scope: IAM-USER-001, IAM-KEY-001, IAM-ID-001, IAM-POLICY-002 and
M1-QUERY-001 in the M1 operation contract and TDD. This is independent regression
coverage for the companion Core validation fix, not an expansion of the API.

The pinned [IAM model](https://github.com/aws/api-models-aws/blob/a0767ac42e279dfc8b311564c33436f8abfd3031/models/iam/service/2010-05-08/iam-2010-05-08.json)
has verified SHA256
`c1f74d3eda269e4fa2f00b57d57ed19c0e0a6d7fc7c70d4e351e319d178430f9`.
CreateUser.UserName uses `userNameType` (1–64); the other ten scoped UserName
inputs use `existingUserNameType` (1–128). Both have the ASCII name pattern
`^[\w+=,.@-]+$`. Core previously applied 64 to all eleven inputs.

## Fifty-three signed controls

`checkExistingUserNameBounds` runs after both probe keys are Active and the
explicit deny is removed. It covers GetUser, DeleteUser, CreateAccessKey,
ListAccessKeys, UpdateAccessKey, DeleteAccessKey, PutUserPolicy, GetUserPolicy,
ListUserPolicies and DeleteUserPolicy. For each operation:

- A 65-character name and a 128-character name containing all allowed punctuation
  each require NoSuchEntity/404 for bootstrap and AccessDenied/403 for the
  ordinary caller: forty controls.
- A 129-character name requires ValidationError/400 for bootstrap: ten controls.

Three additional bootstrap CreateUser requests with 65, 128 and 129 characters
require ValidationError/400, preserving the creation limit. Positive one/64-name
creation and malformed-name cases are covered by the companion Core regression;
this helper does not claim those positive creations through the SDK.

The complete baseline contains only the two independently known users with names
at most 64 characters, so the 65/128-character targets are proven absent. Admitting
such a target tests model validation followed by authorization/lookup, not longer
user creation. The ordinary caller has exact original-user resources and cannot
access the absent target. Requests carry otherwise valid original key IDs,
Inactive status, known read-policy name and submitted document when applicable.
These local error/order expectations remain subject to the deferred AWS reference
gate; no reference equivalence is claimed.

Every form POST uses the pinned signer, explicit caller credentials, IAM Version
2010-05-08, configured region and guarded transport. Full error XML must match
HTTP status, namespace, Sender/code, bounded nonempty message and correlated
XML/header request ID. Client-side rejection cannot count as server execution.

## Complete preservation and bounded verification

The shared preservation executor snapshots the known bootstrap policy and key
date, then verifies the complete two-user/three-key inventory, all modeled user
fields, Active metadata and ordering, exact read/bootstrap policy names/text,
authorized omitted-name GetUser and exact identities under both probe keys.
Ten reads repeat after every control. An independent twenty-second final context
repeats them after success, lost responses, failure or caller cancellation.
Verification cannot repair state or make a failed control pass. No returned
unknown name or ID becomes a write/cleanup target.

Passing execution makes 605 calls: two snapshots, ten initial reads, 53 controls
each followed by ten preservation reads, and ten final reads. It allocates no
resource and performs no successful mutation. Existing public workflow/process
teardown remains mandatory. The rotation, two-key-limit and delete-conflict
cases include the result; ordered 161 SDK / 180 combined cases and schemas remain
unchanged. Existing required, optional and key-boundary inventories retain their
132/242/198-call bounds.

`TestExistingUserNameBoundsWireAndPreservation` uses an independently specified
53-request oracle and synthetic IAM/STS XML through the actual signer and pinned
SDK. It checks complete parameters, signer/scope/version/endpoint, error code/
status/namespace/IDs, every preservation property after each control, accepted
invalid responses, lost responses and cancellation. Final reads require a fresh
bounded context and cannot hide earlier failures. No Core imports, sockets or
private server state are used.

The companion [Core PR #50](https://github.com/gonz0w/aervium-core/pull/50),
head `76471b52ac0665e4f8e6984675b5a03ecb3626af`, must be reviewed/merged first.
Against unchanged Core main `be0ad5326dc224b24007ce1f2c4879dba59177a3`, the new
helper fails and the three enclosing cases fail (177/180 pass). Against the
fixed head, ordinary and freshly race-built Core/client executions each pass
180/180 with unchanged ordered IDs/names versus the key-boundary batch. Foundation
and full local Go quality pass, including ordinary/race scripted regressions,
security tools, bounded existing fuzz targets and BSD cross-builds. The ordinary
probe binary is restored afterward. Exact Conformance head/required CI are
recorded in its PR. Reports contain booleans; credentials, documents, raw responses
and private audit capture are not published.

Other name/path/policy/session boundaries, cursor interleavings, CLI and final
native/fuzz/artifact acceptance remain open. Historical native/fuzz evidence
retains its original sources. AWS reference and dedicated AMD64 performance stay
deferred; M1 and C1/C2 gates are not closed by this change.
