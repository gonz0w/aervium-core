# Trust creation quota boundaries

Approved scope: IAM-ROLE-001, IAM-ATOMIC-001, STS-TRUST-001,
STS-SESSION-001 and M1-QUERY-001 in the approved M1 design. This extends the
registered [creation trust-document helper](create-role-trust-document-contract.md)
after the merged [replacement quota checks](update-trust-quota-contract.md).
Core, API behavior, dependencies and report schema remain unchanged.

[AWS's published IAM quotas](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html)
(checked 2026-10-06) list a default trust-policy length of 2,048 characters,
adjustable to 8,192. This batch checks the implemented M1 default. Whitespace
accounting and exact error/authorization ordering below are local contract
evidence. It does not establish adjustable quotas or an AWS reference observation.

## Independently known state and owned name

`checkCreateTrustQuota` receives two known roles, two sorted original inline
policies, independently supplied reader trust, bootstrap credentials and the
actual issued session. Setup requires nonempty distinct role names, a configured
account, valid clients/credentials and reader trust matching the supplied source.
No original role may collide case-insensitively with _trust-document. The local
quota generator requires an admitted UTF-8 JSON object beginning with `{`, no
existing Id, and room for metadata/whitespace within the 131,072-character model.
These are fixture requirements, not additional server grammar rules.

Six public reads check complete original ListRoles fields, exact reader policy
names and both texts, the peer's empty policy inventory and the live session's
complete GetRole. A separate GetRole proves the fixed name _trust-document
absent. Bounded cleanup registers before any creation attempt, including requests
expected to reject. Returned/discovered names never become cleanup targets.

## Three successful creation cycles

Only inert Id metadata made from literal `é` is added to the known trust.
Character counting excludes space, tab, CR and LF. Literal Latin-1 separates
characters from UTF-8 bytes; accepted maximum documents exceed 2,048 bytes.
The principal/action and executable trust remain unchanged.

Three sequential cycles create the fixed role with 2,047 characters, exactly
2,048 characters, and outer space/tab/CR/LF around that maximum. Each CreateRole
requires the expected name, root path/account-bound ARN, valid date, default
3,600-second duration, omitted Description/unsupported fields and exact trust.
The role ID must differ from both originals and every earlier quota creation.
GetRole must match every returned field; ListRolePolicies must be empty.

Six preservation reads then require the exact sorted three-role inventory and
all original policy/session fields. The temporary role is deleted, explicitly
absent, and the six original reads must pass before another cycle starts. At
most one temporary role is live. No policy, user, key or session is allocated;
this batch does not issue a new session for each decorated trust.

## Four signed overflow and duplicate controls

The same valid 2,049-character trust runs under bootstrap and the actual session:

| Target state | Bootstrap response | Session response |
| --- | --- | --- |
| Fixed name absent, before successful allocation | LimitExceeded / 409 | AccessDenied / 403 |
| Fixed role exists at exactly the trust limit | EntityAlreadyExists / 409 | AccessDenied / 403 |

Every signed IAM POST uses Version 2010-05-08 and forwards the actual session
token. Exact HTTP status, IAM namespace, Sender/code, bounded nonempty message
and correlated XML/header request ID must pass. Absent-name controls require
explicit absence and all six original reads. Duplicate controls require exact
temporary-role GetRole, empty temporary policies, the complete three-role
inventory and original policy/session preservation. Unexpected acceptance or
changed trust/identity fails even after cleanup. This distinguishes quota from
model admission and proves local authorization-before-existence-before-quota
ordering without inventing a replacement on CreateRole.

## Cleanup, call bounds and independent regressions

A fresh twenty-second background finalizer always attempts DeleteRole and
GetRole absence for only the proven-absent fixed name, then original public
verification, even if an earlier cleanup stage fails. Successful deletion or
NoSuchEntity is accepted. Lost committed writes, cancellation, persistent roles,
denied cleanup or changed original state cannot become a pass. Original roles,
trust and inline policies are never deleted or repaired.

Passing execution adds 100 calls: six baseline reads plus one ownership read,
two eight-call absent-name controls, three seventeen-call creation/deletion
cycles, two nine-call duplicate controls, then eight cleanup/final reads.
The previous 66-call lifecycle and 127-call rejection plans remain unchanged;
their composed creation helper now makes 293 calls inside existing
session-current-policy-allow and encoded-role-policy-roundtrip cases. Ordered
161 SDK / 180 combined report inventories remain unchanged.

`TestCreateTrustQuotaSDKSequenceAndCleanup` independently constructs the documents,
100-request oracle and original/temporary fields. Actual SDK signing/decoding
checks exact forms, caller scopes, target and session token. Parallel synthetic
subtests cover every request's loss, post-ownership cancellation, preexisting
names, lost committed creation, accepted overflow, duplicate/previous role IDs,
original and temporary role fields, policy text/collections/markers, error/status/
namespace/ID/message corruption, persistent roles and denied cleanup. Remaining
cleanup stages and final verification remain mandatory after earlier failure.
Twenty-seven preflight scenarios reject invalid clients, credentials, inventories,
source trust, character/quota/model room and missing account before transport.

## Focused validation and remaining acceptance

```sh
sh tools/go.sh test ./internal/probe -run '^TestCreateTrustQuota' -count=1
sh tools/go.sh test -race ./internal/probe -run '^TestCreateTrustQuota' -count=1
sh tools/go.sh run-tool staticcheck ./internal/probe
make check lint test secrets
python3 tools/run-local-probe.py --roles --diagnostics \
  --server /absolute/reviewed/aervium-dev
```

New ordinary/race and related creation trust regressions pass. One ordinary
SDK/operator integration passes 180/180 against reviewed Core
`ce4e3918435d71a95add7929a708a74ed37ffb43`, preserving the exact ordered inventory
from the replacement-quota batch. Restoration, audit pairing/redaction, shutdown
and protected fixture cleanup pass. The PR records its exact signed head and
required focused self-hosted CI. Full local quality, a second race-built
integration, native BSD and extended fuzz are not repeated for this leaf change.

Local policy-count caps, broader grammar, session inputs, cursor interleavings
and final traceability remain open. Historical native/fuzz sources retain their
original pairs; final CLI/native/fuzz/artifact acceptance stays separate. AWS
reference and dedicated AMD64 performance remain deferred. This does not close
M1 or establish released C1/C2 equivalence. Documents, credentials, raw responses
and private audit captures stay in memory; published reports contain booleans.
