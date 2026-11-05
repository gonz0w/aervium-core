# User identity-policy array authorization

Approved scope: IAM-POLICY-001/002, IAM-USER-001, IAM-KEY-001,
IAM-ATOMIC-001, STS-IDENTITY-001 and M1-QUERY-001 in the approved M1 contract/TDD.
This follows user policy grammar admission and trust array authorization with
independent identity-policy decisions. Core, API behavior, dependencies and
report schema remain unchanged. These are local assertions, not AWS reference
observations or released equivalence evidence.

## Independently known original and baseline

`checkUserArrayAuthorization` receives two complete known users, two Active probe
keys, bootstrap credentials and the exact original five-action read/key policy.
Setup requires configured same-account fields, valid dates/keys/callers, distinct
names/key IDs, no collision with the fixed negative read target array-absent, and
the fixture's canonical original policy. This canonical text requirement is a
fixture restriction, not additional server grammar. Original and every candidate
fit the model/raw character range and 2,048-character non-whitespace quota.

Two public snapshots capture only the known bootstrap-admin text and bootstrap
key date. Nine baseline reads require complete known users, all three key metadata
records, exactly read with known text on the probe user, exactly bootstrap-admin
with captured text on the bootstrap user, and complete STS identity under both
probe keys. The probe user's access is tested separately, so intentional denial
cannot mask a state-preservation assertion.

Only the known probe-owned read policy is replaced. Its original allowance must
be removed from the authorization state to make admitted array matching
independent. No returned name/text becomes a mutation target. Bootstrap policy,
users, keys and statuses are never written. No user, key, role, session or inline
policy is allocated; the same existing policy name is reused throughout.

## Eight phases and thirty-six SDK decisions

Candidates grant only GetUser/ListAccessKeys on the two independently known
local users, with selective/all-action denies. Exact current policy text and all
nine baseline reads are required after each replacement and decision group.

| Submitted phase | Independent decisions |
| --- | --- |
| Allow Action [uppercase GetUser, ListAccessKeys], Resource [bootstrap ARN, probe ARN] | Both actions on both users allow; ungranted action and absent-resource reads deny |
| Reverse both arrays and uppercase ListAccessKeys | Same decisions with each member in the other position |
| Allow only GetUser on bootstrap ARN | Bootstrap GetUser allows; other action/resource combinations deny |
| Allow both actions only on probe ARN | Both probe reads allow; both bootstrap reads deny |
| Statement [both-user/action Allow, probe GetUser Deny] | Only probe GetUser denies; other three reads allow |
| Reverse selective deny/allow statements | Same selective decisions |
| Statement [both-user/action Allow, matching Action/Resource array Deny] | All four reads deny |
| Reverse deny/allow statements and deny array members | All four reads still deny |

Seventeen allowed SDK reads require complete expected User or key metadata,
including captured bootstrap key date and both known probe key dates/statuses.
Nineteen denied SDK decisions require decoded AccessDenied/403 with bounded
nonempty message and valid retained public response metadata. The ungranted
GetUserPolicy action targets the existing read policy; array-absent GetUser
separates resource nonmatching from entity lookup. This verifies action/resource
membership, case-insensitive action matching, independent action/resource
requirements and explicit deny precedence in either statement order.

The temporary permission to read bootstrap user/key metadata exists only in the
private loopback developer fixture. It adds no write action and returns no secret
key field. The original policy is restored before the workflow continues with
rotation and deletion. Role-session array decisions remain a separate follow-up.

## Paired raw denial and retained identity evidence

Each of nineteen denied SDK decisions repeats the same input under the first
actual probe key through the raw signer. IAM POST uses Version 2010-05-08 with no
session token. Exact namespace, Sender/code/status, bounded nonempty wire message
and correlated XML/header request ID must pass. These raw checks cover the pinned
SDK's message fallback and XML-ID correlation limits. Every decision group then
requires exact complete public state and both STS identities, including phases
where all ordinary read decisions deny. Unexpected acceptance or changed state
fails even after restoration.

## Fresh restoration and independent oracle

Before the first replacement, a fresh twenty-second background finalizer is
registered. It puts only the independently supplied original read text, attempts
original baseline verification even if that write fails, then independently
attempts omitted-name GetUser and ListAccessKeys under the probe key. Those two
access checks still run if baseline verification or either preceding stage fails.
Lost committed writes, cancellation, denied restoration, changed original state
and persistent narrowed/denied access cannot become a pass. Other policies and
unknown resources are never repaired or deleted.

Passing execution adds 482 calls: eleven snapshot/baseline reads, eight ten-call
replacement/preservation groups, seventeen ten-call admitted decision groups,
nineteen eleven-call paired denial groups and twelve restoration/final reads.
Ordered 161 SDK / 180 combined entries stay unchanged inside
omitted-name-second-key-rotation, two-key-limit and delete-conflict. Earlier
97/330 document, 182 aggregate quota, 356 count and 457 grammar plans remain
unchanged; this user document/quota/count/grammar/authorization portion totals
1,904 calls.

`TestUserArrayAuthorizationSDKSequenceAndRestoration` independently supplies
literal documents, all decisions, complete users/key fields and the 482-request
oracle. It checks exact SDK/raw forms, versions, endpoint/path, both caller keys
and no session tokens. Parallel faults cover every request loss/cancellation,
lost first/last committed writes, policy/user/key/identity fields, ordered
collections/markers, snapshot admission, accepted/wrong SDK denials, complete raw
envelope corruption and failure of each final restoration/access stage.
Preflight regressions reject invalid clients, users/keys/statuses, source text,
caller/account setup, known-name collision and fixture size before transport.

## Focused verification and remaining gates

```sh
sh tools/go.sh test ./internal/probe -run '^TestUserArrayAuthorization' -count=1
sh tools/go.sh test -race ./internal/probe -run '^TestUserArrayAuthorization' -count=1
sh tools/go.sh run-tool staticcheck ./internal/probe
make check lint test secrets
python3 tools/run-local-probe.py --roles --diagnostics \
  --server /absolute/reviewed/aervium-dev
```

Focused ordinary/race and related policy/key/identity regressions, affected-package
analysis and foundation checks pass. One ordinary SDK/operator run passes 180/180
against clean reviewed Core `ce4e3918435d71a95add7929a708a74ed37ffb43`, preserving
the trust authorization batch's exact ordered inventory. Restoration, audit
pairing/redaction, shutdown and protected fixture cleanup pass. The PR records
its signed head and required focused self-hosted CI. Full/native/extended-fuzz
checks remain deliberate milestone gates; historical pairs keep their source heads.

Role-session array decisions, session input boundaries, cursor interleavings and
final traceability remain open. Final CLI/native/fuzz/artifact acceptance is
separate. AWS reference and dedicated AMD64 performance remain deferred. This
does not close M1 or establish C1/C2 equivalence. Credentials, documents, raw
responses and private audit stay in memory; reports contain booleans.
