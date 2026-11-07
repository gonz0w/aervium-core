# Role-session identity-policy array authorization

Approved scope: IAM-POLICY-001/002, IAM-ROLE-001, IAM-ATOMIC-001,
STS-SESSION-001, STS-IDENTITY-001 and M1-QUERY-001 in the approved M1 contract/TDD.
This follows role grammar admission with independent authorization decisions.
Core, public API behavior, dependencies and report schema stay unchanged. These
are local assertions, not AWS reference observations or released equivalence evidence.

## Independently known originals and preservation

`checkRoleArrayAuthorization` receives two complete independently known roles,
exact read/second originals, bootstrap credentials, the actual retained session
and its independently known session name. Setup checks clients, same-account
role fields/trusts/durations, distinct names, no collision with array-absent,
signers/token, exact canonical GetRole fixture grants (allowing outer whitespace)
and raw/model/aggregate room. The conservative size guard reserves twice the
largest candidate; this is a fixture guard, not an API quota-boundary assertion.
The canonical-original restriction is not a new server grammar rule.

Six public baseline reads require complete ListRoles fields/trusts, exactly
read/second with both known texts, empty peer policies and configured account/
role-ID/session-name relationships in STS GetCallerIdentity. Initial and final
GetRole access checks are separate from preservation, so an intentional GetRole
denial cannot mask a state assertion.

Both originals grant GetRole on the reader. Leaving either grant in place would
mask a missing array match. Before the phases, second is replaced by a compact
PutRolePolicy editing deny that grants no read permission. Every phase replaces
read; exact current read/second texts remain public baseline expectations.
No returned name/text becomes a mutation target. Trust, peer policies and other
resources are never repaired. No role/user/key/session/inline policy is allocated.

## Eight phases and thirty-six SDK decisions

| Submitted read phase | Independent session decisions |
| --- | --- |
| Allow Action [uppercase GetRole, ListRolePolicies], Resource [peer ARN, reader ARN] | Both actions on both roles allow; ungranted action and absent-resource reads deny |
| Reverse both arrays and uppercase ListRolePolicies | Same decisions with each member in the other position |
| Allow only GetRole on peer ARN | Peer GetRole allows; other action/resource combinations deny |
| Allow both actions only on reader ARN | Both reader reads allow; both peer reads deny |
| Statement [both-role/action Allow, reader GetRole Deny] | Only reader GetRole denies; other three reads allow |
| Reverse selective deny/allow statements | Same selective decisions |
| Statement [both-role/action Allow, matching Action/Resource array Deny] | All four reads deny |
| Reverse deny/allow statements and deny array members | All four reads still deny |

Seventeen allowed SDK reads require complete known Role fields or exact policy
names/empty peer collections. Nineteen denied SDK decisions require decoded
AccessDenied/403 and bounded nonempty message/valid retained public metadata.
GetRolePolicy on known read isolates an ungranted action. GetRole on array-absent
isolates resource nonmatching from entity lookup. All six baseline reads follow
every successful replacement and every decision group, even when all ordinary
reads deny. The temporary grants permit only GetRole/ListRolePolicies on the two
known roles inside the private loopback fixture.

Each denial repeats the same input through the raw signer using the actual
session credentials and token. IAM POST Version 2010-05-08, exact namespace,
Sender/code/status, bounded nonempty wire message and correlated XML/header
request IDs must pass. These paired checks cover the pinned SDK's message
fallback and XML-ID correlation limits. IAM/STS SDK calls also forward the same
retained session token throughout; no fresh session is issued.

## Independent restoration and regression oracle

Before the first replacement, a fresh twenty-second background finalizer is
registered. It attempts both supplied original puts even after the first fails,
then original baseline verification even after a failed put, then complete
session GetRole even after baseline failure. Lost committed writes, cancellation,
denied restoration, changed original state and persistent narrowed/denied access
retain failure. Outer workflow/process finalizers still own role/session teardown.

Passing execution adds 350 calls: seven initial baseline/access reads, seven
second-narrowing/preservation calls, eight seven-call read replacement groups,
seventeen seven-call admitted decision groups, nineteen eight-call paired denial
groups and nine restoration/final reads. Earlier 63/208 document, 120 aggregate
quota, 251 count and 327 grammar plans stay unchanged; this role document/quota/
count/grammar/authorization portion totals 1,319 calls. Ordered 161 SDK / 180
combined entries stay unchanged inside session-current-policy-allow and
encoded-role-policy-roundtrip.

`TestRoleArrayAuthorizationSDKSequenceAndRestoration` supplies literal documents,
all decisions, complete roles/trusts and the independent 350-request oracle.
It checks actual SDK/raw forms, signers, IAM/STS versions/endpoints and session
forwarding. Parallel faults cover every request loss/cancellation, lost committed
first/last replacements, complete role/trust/policy/identity corruption,
collections/order/membership/markers, SDK denial metadata, all nineteen raw error
envelope corruptions and every independent restoration/access stage. Thirty-one
preflight modes reject invalid clients, roles/policies, credentials/token,
account/session setup, known-name collision and fixture size before transport.

## Focused validation and remaining gates

```sh
sh tools/go.sh test ./internal/probe -run '^TestRoleArrayAuthorization' -count=1
sh tools/go.sh test -race ./internal/probe -run '^TestRoleArrayAuthorization' -count=1
sh tools/go.sh run-tool staticcheck ./internal/probe
make check lint test secrets
python3 tools/run-local-probe.py --roles --diagnostics \
  --server /absolute/reviewed/aervium-dev
```

New ordinary/race and related policy/session regressions, affected-package
analysis and forty foundation checks pass. One ordinary SDK/operator run passes
180/180 against clean reviewed Core `ce4e3918435d71a95add7929a708a74ed37ffb43`,
preserving the preceding user-array batch's exact ordered inventory. Restoration,
audit pairing/redaction, shutdown and protected fixture cleanup pass.
Required focused self-hosted CI records the exact signed head.
Full/native/extended-fuzz checks remain deliberate milestone gates; historical
source pairs retain their recorded scope.

Session input boundaries, cursor isolation/interleavings and final traceability
remain open. Final CLI/native/fuzz/artifact acceptance is separate. AWS reference
and dedicated AMD64 performance remain deferred. This does not close M1 or
establish C1/C2 equivalence. Reports contain booleans; credentials, documents,
raw responses and private audit remain in memory.
