# Trust creation grammar and state preservation

Approved scope: IAM-ROLE-001, IAM-ATOMIC-001, STS-TRUST-001,
STS-SESSION-001 and M1-QUERY-001 in the approved M1 contract/TDD. This extends
creation trust-document checks after the merged replacement grammar batch.
Core, public behavior, dependencies and report schema remain unchanged.
Restricted grammar and error ordering are local assertions; no AWS reference
observation or equivalence is claimed.

## Independently known fixture and ownership

`checkCreateTrustGrammar` receives two complete known roles, two sorted original
reader policies, independently supplied canonical direct-user trust, bootstrap
credentials and the actual issued session. It reuses the unchanged
`trustGrammarDocuments` generator from the replacement helper. Setup requires
same-account reader ARN and canonical single-user Allow sts:AssumeRole source,
matching decoded trust, valid distinct callers/token and nonempty distinct names.
These are fixture restrictions, not additional server grammar rules. Every
candidate fits the model and 2,048-character non-whitespace trust quota, isolating
grammar from size. No original role may collide with _trust-document.

Six initial public reads require exact complete ListRoles, both reader policy
names/texts, empty peer policies and usable session GetRole. A separate GetRole
proves the fixed name absent. Cleanup registers before any attempted creation,
including controls expected to reject. Returned/discovered names never become
cleanup targets; original roles/trusts/policies are never rewritten or removed.

## Twenty-seven malformed forms under two callers

Every malformed candidate is submitted while the fixed name is absent, under
bootstrap and the actual session with its token. The inventory matches the
replacement grammar batch: empty Statement, unknown/duplicate keys, unsupported
Resource/NotPrincipal, wildcard or invalid Action arrays, unsupported/invalid
AWS/Service/Federated/foreign-root/role/session principals, invalid condition
operator/key/values/ExternalId bounds, Effect/Version spellings and null metadata.

Bootstrap must return MalformedPolicyDocument/400; session must return
AccessDenied/403. Signed IAM POST uses Version 2010-05-08 and requires exact
status, IAM namespace, Sender/code, nonempty bounded message and correlated
XML/header request ID. Each of 54 controls requires explicit proposed-name
absence and all six original preservation reads. Unexpected acceptance or
changed original state fails, even after successful cleanup. This records local
authorization-before-grammar ordering without claiming AWS observations.

## Five complete creation and deletion cycles

Admitted forms retain the exact known direct-user principal or narrow its trust:

| Submitted form | Assertion |
| --- | --- |
| Id and Sid metadata | Exact submitted text, modeled defaults |
| Action array with uppercase matching and duplicate AWS principal array | Array/case admission and exact retrieval |
| Two identical Statement array entries | Duplicate entries admitted, unlike duplicate JSON keys |
| StringEquals/ExternalId array | Conditional form admitted with exact retrieval |
| Conditional form with outer space/tab/CR/LF | Whitespace survives encoded retrieval |

Each cycle creates only the fixed name. Complete returned fields require root
path/account-bound ARN, valid date, default 3600-second duration, omitted
Description/unsupported fields and exact encoded trust. Role IDs must differ
from both originals and every earlier cycle. GetRole must match the complete
creation response; ListRolePolicies must be empty. Six preservation reads
require the exact sorted three-role inventory, original trust/policy fields and
usable original session. DeleteRole, explicit absence and all six original reads
must pass before recreation. At most one temporary role is live; no user, key,
policy or session is allocated. No fresh AssumeRole decision is checked per
array/ExternalId member; that remains a separate authorization gap.

## Bounded cleanup and independent regression oracle

A fresh twenty-second background finalizer always attempts DeleteRole, explicit
GetRole absence and original-state verification for only the proven-absent fixed
name. Success/NoSuchEntity deletion is accepted. All stages run even after
removal or absence fails. Lost committed writes, canceled callers, persistent
roles, denied cleanup and changed original state cannot become a pass.

Passing execution adds 532 calls: six baseline reads plus one ownership read,
54 eight-call control/preservation groups, five seventeen-call creation cycles,
and eight cleanup/final reads. Prior 66-call document lifecycle, 127-call
rejections and 100-call creation quota plans remain unchanged; creation
document/quota/grammar coverage totals 825 calls. Existing 161 SDK / 180 combined
report entries remain unchanged inside session-current-policy-allow and
encoded-role-policy-roundtrip.

`TestCreateTrustGrammarSDKSequenceAndCleanup` independently constructs literal
five/27 fixtures and all 532 requests, complete original/temporary role fields
and policy snapshots. Actual SDK signing/decoding checks exact forms, version,
endpoint/path, caller scopes and session token. Synthetic faults cover every
request loss, post-ownership cancellation, preexisting names, committed first/
last creation with lost response, reused IDs, complete role/trust/policy fields,
collections/markers, all 54 controls' acceptance/code/status/namespace/ID/message
corruptions and persistent/denied cleanup. Thirty-five preflight scenarios reject
invalid clients, inventories, signers/token, source and account before transport.
The oracle does not call the production grammar generator to derive expectations.

## Focused validation and remaining gates

```sh
sh tools/go.sh test ./internal/probe -run '^TestCreateTrustGrammar' -count=1
sh tools/go.sh test -race ./internal/probe -run '^TestCreateTrustGrammar' -count=1
sh tools/go.sh run-tool staticcheck ./internal/probe
make check lint test secrets
python3 tools/run-local-probe.py --roles --diagnostics \
  --server /absolute/reviewed/aervium-dev
```

Focused ordinary/race and related creation/shared-grammar regressions, affected
package analysis and foundation checks pass. One ordinary SDK/operator execution
passes 180/180 against clean reviewed Core
`ce4e3918435d71a95add7929a708a74ed37ffb43`, with exact ordered inventory matching
the preceding replacement grammar batch. Cleanup, audit pairing/redaction,
shutdown and protected fixture restoration pass. The PR records its signed head
and required focused self-hosted CI. Native BSD, extended fuzz, a second race-built
integration and full local quality remain deliberate milestone checks.

Independent array/condition authorization, session inputs, cursor interleavings
and final traceability remain open. Historical native/fuzz pairs retain their
source heads; final CLI/native/fuzz/artifact acceptance remains separate. AWS
reference and dedicated AMD64 performance remain deferred. This does not close
M1 or establish released C1/C2 equivalence. Credentials, documents, raw responses
and private audit remain in memory; reports contain booleans.
