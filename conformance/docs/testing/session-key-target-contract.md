# Role-session key target checks

Approved scope: Core's [23-operation contract](https://github.com/gonz0w/aervium-core/blob/be0ad5326dc224b24007ce1f2c4879dba59177a3/docs/milestones/M1-compatibility-identity/operation-scope.md),
TDD sections 5 and 7, and requirement families IAM-USER-001, IAM-KEY-001,
STS-SESSION-001, STS-IDENTITY-001 and M1-QUERY-001. Optional UserName omission
selects an authenticated IAM user; a role session must supply a user explicitly
for every key operation. Empty UserName is a model validation failure, not the
default selection. These are developer expectations; exact AWS codes/order
remain subject to the deferred reference gate.

`checkSessionKeyTargets` runs in the existing role workflow after both read
policies are installed and before source-key deactivation. It strengthens
`session-omitted-key-user-rejected` and `explicit-user-role-operation` without
adding cases or changing the ordered 161 SDK / 180 combined report inventory.

## Scoped controls and rejections

The initial public reads require the exact two roles, read/second policy names
and submitted documents, empty peer policies, complete trusted user and single
Active source-key metadata, authorized session GetRole, original user identity
and issued session identity. Exact policy inventory proves the temporary
`key-targets` name absent before writing. The helper then installs one temporary
role policy permitting only CreateAccessKey, ListAccessKeys, UpdateAccessKey and
DeleteAccessKey on the existing user's exact ARN.

For each of those four actions, independently signed POST requests omit
UserName, then explicitly send its empty value. Update retains the original
source-key ID and valid Inactive status; Delete retains that same ID. Every
request must return full IAM ValidationError/HTTP 400 XML with Sender, nonempty
message and correlated XML/header request ID. Explicit session credentials and
token sign all requests; SDK-local validation cannot substitute for execution.

After each rejection, twelve public reads require both original roles, all
three policy names/texts, empty peer policies, unchanged user fields, exact
Active source-key metadata under both bootstrap and explicit-target session
clients, authorized session GetRole and exact original user/session identities.
These checks detect source-key deactivation/deletion, unwanted key allocation,
policy drift and loss of existing authentication/authorization.

The explicit-target positive sequence uses the same role session:

1. Create one additional key on the known user. Require complete modeled fields,
   distinct key ID and secret, usable exact user identity, and complete original
   plus new Active metadata under bootstrap and session clients.
2. Deactivate only that additional key. Its STS authentication rejects while
   original source-key/session identities and complete Inactive/Active metadata
   remain correct.
3. Reactivate it. Its exact user identity works again; complete metadata and
   original state remain correct.
4. Delete it. Its authentication rejects, both explicit key lists contain only
   the original Active key, and original user/session access remains usable.

The existing explicit GetUser control, omitted session GetUser/ListAccessKeys
cases, source-key deactivation/reactivation and session-lifetime controls remain.
This helper issues no new role/session/user and changes no original key/policy.
Passing execution adds 194 bounded calls: ten initial reads, one policy put,
twelve granted-state reads, eight rejection-plus-twelve-read blocks, four
fourteen-call explicit lifecycle blocks, one policy delete and ten final reads.

## Ownership, failure and evidence boundaries

Cleanup is registered after the full initial baseline and before the policy
put. It uses an independent twenty-second context after ordinary failure,
cancellation or a lost response. Only the proven-absent temporary policy and a
fully validated distinct creation key can become helper cleanup targets. Known
key cleanup accepts NoSuchEntity after a lost committed deletion response.
Policy cleanup similarly accepts absence after a lost/failed put, with complete
final baseline verification still mandatory. A failure remains failed even if
cleanup restores the baseline.

Never adopt malformed/reused creation fields, infer a cleanup ID from an
unknown key list, replace original policies, or repair the source key. Lost or
faulty creation responses can leave an unowned key; final baseline reads fail,
and existing public workflow/process/fixture teardown handles the disposable
fixture. The helper's read assertions do not prove absence of hidden retained
allocation state; documented operator/component counters remain separate.

`TestSessionKeyTargetsWireLifecycleAndCleanup` supplies independent synthetic
IAM/STS XML through the actual pinned signer and SDK. It verifies exact
omitted-versus-empty parameters, target IDs/status, action/service/region/version,
distinct authorities and session-token presence only on session credentials.
It rejects accepted negatives, damaged error envelopes, changed public fields,
lost writes/reads, cancellation, reused/malformed creation data, failed
revocation/reactivation, preexisting policy names, failed cleanup and final state.
Passing and failed request sequences bound ownership and independent cleanup.
These fixtures use no socket, AWS calls, Core imports or private state.

Local ordinary and race-built Core/client SDK/operator execution each pass
180/180 with unchanged ordered IDs/names on reviewed Core
`be0ad5326dc224b24007ce1f2c4879dba59177a3`. Full local Go quality, targeted
race regressions and foundation checks pass; exact PR CI is recorded separately.
Only case booleans cross the report boundary; secrets, tokens, responses,
documents and runtime audit records stay private. Historical native and extended
fuzz records retain their exact candidates. Optional target boundaries under
other principals, remaining model/cursor combinations, CLI, final-candidate
native/fuzz/artifacts and M1/C1/C2 acceptance remain separate. AWS reference and
dedicated AMD64 performance remain explicitly deferred.
