# Trust array authorization decisions

Approved scope: STS-TRUST-001, STS-SESSION-001, STS-IDENTITY-001,
IAM-ROLE-001, IAM-POLICY-002, IAM-ATOMIC-001 and M1-QUERY-001 in the approved
M1 contract/TDD. This follows the creation/replacement grammar batches with
public authorization decisions. Core, API behavior, dependencies and report
schema remain unchanged. These are local contract assertions, not AWS reference
observations or released equivalence evidence.

## Known caller, trust and public baseline

`checkTrustArrayAuthorization` receives complete known user/two-role fields,
original reader policies, canonical direct-user trust, source-user and retained
session credentials, IAM/STS clients and fresh-session factories. Preflight
requires valid distinct caller setup, user/source-trust agreement, a same-account
reader ARN/ID and the unchanged grammar generator's canonical source checks.
Fixture restrictions do not define new server grammar rules.

Eight public baseline reads require the exact complete two-role inventory,
reader policy names/texts, empty peer policies, retained session GetRole, complete
known GetUser and empty source-user policies. The empty identity-policy assertion
makes direct-user versus account-root delegation independent of identity allow.
No user policy or key is written. Cleanup registers before the first trust write;
only the independently supplied original reader trust is a restoration target.

## Nine trust phases and twenty-six SDK decisions

All phases use an Action array with `STS:ASSUMEROLE` and `sts:AssumeRole`.
Candidates are compact and fit the model/default trust quota. Before any public
read or restoration ownership, the helper refuses fixture principals whose
expanded condition documents exceed the 2048-character trust quota.

| Submitted phase | SDK decisions |
| --- | --- |
| AWS array [account root, known user] | Omitted ExternalId allows direct-user grant |
| AWS array [known user, account root] | Omitted ExternalId allows in reversed principal order |
| AWS array [account root] | Denied without the source user's identity allow |
| Direct-user StringEquals/ExternalId array [decision-one, decision-two] | Both values allow; missing, wrong and case-changed values deny |
| Statement array [unconditional Allow, conditional Deny] | Both listed values deny; omitted and unmatched values allow |
| Statement array [conditional Deny, unconditional Allow] | Both listed values deny; omitted value allows |
| Direct-user StringEquals/ExternalId array [2-character minimum, 1224-character maximum] | Both values allow; missing and case-changed values at both boundaries deny |
| Statement array [direct-user Allow, boundary conditional Deny] | Both boundary values deny; omitted value allows |
| Statement array [boundary conditional Deny, direct-user Allow] | Both boundary values deny; omitted value allows |

This proves principal membership, case-insensitive action matching, ExternalId
membership/case sensitivity, nonmatching condition behavior and explicit deny
precedence independently of statement order. The 1224-character value includes
the supported punctuation; its case-changed control differs only in the last
character, detecting truncated comparison as well as case folding. Length/pattern
admission and invalid adjacent inputs remain covered by the separate
[session input boundaries](session-input-boundary-contract.md). Temporary root
delegation is scoped to the known probe-owned reader; no identity policy grants it to additional users.
Every replacement and decision group requires all eight complete preservation
reads, changing only the independently expected encoded reader trust. Original
role IDs/fields, peer trust, policy names/texts, source user and empty identity
policy inventory remain equal. The original session remains usable throughout.

## Eleven complete and usable fresh sessions

Every allowed decision submits the same session name trust-array-session and an
explicit 900-second duration. Complete credentials/assumed-role fields and
request-bound expiration must pass. Each key, secret and token differs from the
source/retained credentials and every preceding fresh session. Supplied factories
receive those exact credentials; fresh IAM GetRole must match every current
reader field/trust, and STS GetCallerIdentity must match the known account,
role ID/session name and account-bound assumed-role ARN.

No individual session-revocation operation exists in the approved subset. The
helper allocates eleven bounded sessions; the existing outer workflow owns reader
role deletion and process/fixture teardown, invalidating all its sessions,
including issuance whose response was lost. Restoring trust does not revoke
already issued sessions. This batch does not independently prove denied issuance
allocates no hidden session; component/operator allocation evidence remains separate.
No role, user, key or inline policy is allocated by this helper.

## Paired SDK and raw denial evidence

Fifteen denied decisions require decoded SDK AccessDenied/403 with valid retained
public response metadata and a bounded nonempty decoded message. Each repeats the
same input through the independent raw signer, requiring exact STS namespace,
Sender/code/status, nonempty wire message and correlated XML/header request ID.
The pinned SDK can supply a message fallback and use a header ID without
correlating the XML ID; raw checks establish those missing wire dimensions.
Unexpected acceptance or changed public state fails, even after restoration.

## Bounded restoration and independent regressions

A fresh twenty-second background finalizer restores only the known original
reader trust, then attempts original public verification even if the write fails.
Original policies, peer trust, source user and its empty policy inventory are
never repair targets. Lost writes/issuance, canceled callers, denied restoration or persistent trust
cannot become a pass. Passing execution adds 369 calls: eight baseline reads,
nine nine-call replacement groups, eleven eleven-call successful issuance groups,
fifteen ten-call paired denial groups and nine final restoration/verification calls.
Existing 161 SDK / 180 combined report entries stay unchanged inside
session-current-policy-allow and encoded-role-policy-roundtrip. The first six
trust phases and other helper plans/grammar fixtures remain unchanged. The boundary extension adds 141 calls,
four successful sessions and seven paired denials to the earlier 228-call helper.

`TestTrustArrayAuthorizationSDKSequenceAndRestoration` supplies literal independent
documents/decisions and all 369 requests. It checks actual SDK/raw forms, endpoint,
version, caller scopes, forwarded tokens and exact fresh factory credentials.
Parallel faults cover every request loss/post-ownership cancellation, lost first/
last writes and issuance, complete role/user/policy/identity fields, collections,
expiration/credential/unsupported session fields, reused credentials, nil fresh
clients, SDK rejection metadata and complete raw denial envelope corruption.
Expiration corruption uses fixed far-past/future UTC timestamps: a one-second
offset from transport time can legitimately enter the client-observed call
interval after a signing/decoding delay. The separate fixed-clock
`TestSessionFieldRegressions` retains exact interval/whole-second boundary checks;
the production expiration tolerance is unchanged.
Fixture preflight regressions reject invalid clients, factories, callers,
inventories, known user/role/source and account before transport. A valid
long-path user fixture satisfies the earlier grammar/source checks but fails the
new expanded trust-quota guard without reaching transport.

## Focused validation and remaining gates

```sh
sh tools/go.sh test ./internal/probe -run '^TestTrustArrayAuthorization' -count=1
sh tools/go.sh test -race ./internal/probe -run '^TestTrustArrayAuthorization' -count=1
sh tools/go.sh run-tool staticcheck ./internal/probe
make check lint test secrets
python3 tools/run-local-probe.py --roles --diagnostics \
  --server /absolute/reviewed/aervium-dev
```

Focused ordinary/race, related trust/session regressions, affected-package analysis
and foundation checks pass. One ordinary SDK/operator run passes 180/180 against
clean reviewed Core `ce4e3918435d71a95add7929a708a74ed37ffb43`, with exact ordered
inventory matching the creation grammar batch. Restoration, audit pairing/redaction,
shutdown and protected fixture cleanup pass. The PR records its signed head and
required focused self-hosted CI. Historical native/fuzz pairs retain their source
heads; full/native/extended-fuzz acceptance remains a deliberate milestone gate.

Boundary matching now has local public coverage alongside the separate input
admission controls. Hidden rejected-session allocation and final traceability
remain open. Final CLI/native/fuzz/artifact acceptance is separate. AWS reference and dedicated AMD64 performance
remain deferred. This does not close M1 or establish C1/C2 equivalence. Documents,
credentials, responses and private audit remain in memory; reports contain booleans.
