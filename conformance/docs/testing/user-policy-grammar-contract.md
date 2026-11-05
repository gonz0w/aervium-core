# User inline-policy grammar and preservation

The later [user array authorization follow-up](user-array-authorization-contract.md)
adds independent Action/Resource member decisions, selective/all-action denies,
paired SDK/raw denial evidence and exact original read-policy restoration. Its
482-call plan stays separate from the unchanged admission helper below.
Historical native/fuzz evidence retains its source pairs.

Approved scope: IAM-USER-001, IAM-KEY-001, IAM-POLICY-001/002,
IAM-ATOMIC-001, STS-IDENTITY-001 and M1-QUERY-001 in the approved M1 contract/TDD.
This extends the registered user document helper after the
[role grammar batch](role-policy-grammar-contract.md) and
[user count checks](user-policy-count-contract.md). Core, dependencies, public
API behavior and report schema stay unchanged. These restricted grammar and
error-order assertions are local developer checks, not AWS reference observations.

## Complete known baseline and ownership

`checkUserPolicyGrammar` receives two independently known users, two Active probe
keys, bootstrap credentials and the original five-action read/key allowance.
Clients, nonempty/distinct names, key fields/statuses, distinct credentials and
original document setup must pass. The original must be a UTF-8 JSON object with
admitted raw characters within the model. Every proposed document plus the
original must fit the 2,048 non-whitespace aggregate quota. Setup checks fixture
room without parsing the server's grammar or inspecting hidden state.

Two public snapshots establish the known bootstrap-admin policy text and
bootstrap key date. Ten baseline reads require complete users, both probe keys,
the bootstrap key, exact probe/bootstrap policy names/texts, omitted-name GetUser
and STS identities under both probe keys. GetUserPolicy proves grammar-input
absent before ownership. Returned policy collections never supply cleanup targets.
Original/bootstrap policies, users and keys are never replaced or repaired.

## Four admitted forms

Four SDK puts reuse that one fixed name, preserving exact submitted text:

| Document | Public assertion |
| --- | --- |
| Statement object with string Action/Resource | Compact editing deny admitted and retrieved exactly |
| Id/Sid metadata, array Actions including uppercase matching, duplicate wildcard Resources | Supported array/metadata admission |
| Statement array containing two identical entries | Duplicate statement entries admitted, distinct from duplicate JSON keys |
| Previous two-entry array with outer space/tab/CR/LF | Replacement preserves exact whitespace |

Temporary policies deny only PutUserPolicy/DeleteUserPolicy, which the original
user allowance cannot perform. They add no permission and preserve the original
GetUser/key allowance. Eleven complete public preservation reads follow each put:
exactly grammar-input/read and every known text, both complete users, all three
keys, bootstrap policy, omitted-name GetUser and both probe identities. At most
two probe policies coexist. No user/key/role/session is allocated.

Array admission alone does not prove which member matched an authorization
decision. The local 64/65-statement limit remains isolated by the role helper;
compact 64-entry documents exceed the smaller user aggregate quota, so this batch
makes no independent user statement-limit claim.

## Sixteen malformed replacements under two callers

Each invalid document targets the known grammar-input policy under bootstrap
and the first actual probe-user key. The documents cover:

- Empty Statement array, unknown root key, duplicate Version and Effect keys.
- Unsupported identity Condition, NotAction, NotResource and Principal.
- Action array with null and Resource array with a numeric member.
- Unsupported partial action glob and a same-account wildcard user ARN.
- Lowercase Effect, unsupported Version, null Sid and null Id.

Bootstrap requires MalformedPolicyDocument/400; the ordinary user requires
AccessDenied/403. Every signed IAM POST uses Version 2010-05-08 and the known
caller, with no role-session token. Exact status, IAM namespace, Sender/code,
bounded nonempty message and correlated XML/header request ID must pass. Eleven
complete public reads then require the last two-entry whitespace document and
all original state/identities. This verifies atomic replacement rejection and
local authorization-before-grammar ordering. Unexpected acceptance or altered
state retains failure even after successful cleanup.

## Cleanup, bounds and independent regressions

Cleanup registers before the first write. A fresh twenty-second background
context attempts Delete/Get for grammar-input, accepting removal or NoSuchEntity,
requiring absence and checking all ten original preservation reads despite an
earlier cleanup failure. Only the proven-absent fixed name is owned. Lost committed
writes, caller cancellation, persistent policies and altered originals cannot pass.

Passing execution adds 457 calls: twelve snapshot/baseline reads, one ownership
read, four twelve-call admission groups, thirty-two twelve-call signed control/
preservation groups and twelve cleanup/final reads. Existing 97-call document
lifecycle, 330-call document rejection, 182-call aggregate quota and 356-call
count plans remain unchanged. The document/quota/count/grammar portion now totals
1,422 calls inside omitted-name-second-key-rotation, two-key-limit and
delete-conflict. Ordered 161 SDK / 180 combined report entries stay unchanged.

`TestUserPolicyGrammarSDKSequenceAndCleanup` provides an independent 457-request
oracle, literal documents, the actual five-action original allowance shape and
known complete state. Real IAM/STS SDK signing/decoding verifies forms, endpoints/
paths, versions, callers and absence of session tokens. Parallel faults cover
every request loss/cancellation after ownership, preexisting names, lost committed
first/final puts, denied SDK results, complete policy/user/key/identity corruption,
collections/markers and every signed control's acceptance/code/status/namespace/
request-ID/message corruption. Cleanup and original reads remain mandatory after
an earlier cleanup error. Invalid bootstrap snapshot dates fail; a different valid
snapshot date establishes a baseline rather than being presumed corruption.
Preflight regressions cover clients, users/keys/statuses, credentials, JSON/UTF-8/
raw characters, aggregate room and model overflow before transport.

## Focused validation and remaining acceptance

```sh
sh tools/go.sh test ./internal/probe -run '^TestUserPolicyGrammar' -count=1
sh tools/go.sh test -race ./internal/probe -run '^TestUserPolicyGrammar' -count=1
sh tools/go.sh run-tool staticcheck ./internal/probe
make check lint test secrets
python3 tools/run-local-probe.py --roles --diagnostics \
  --server /absolute/reviewed/aervium-dev
```

Focused ordinary/race grammar tests, related user policy/key regressions, static
analysis and all forty foundation regressions pass. One ordinary SDK/operator
execution passes 180/180 against reviewed Core
`ce4e3918435d71a95add7929a708a74ed37ffb43`, preserving the preceding role-grammar
batch's exact ordered inventory. Restoration, audit pairing/redaction, shutdown
and protected fixture cleanup pass.
Required focused self-hosted CI records its exact signed head. Full local quality,
a second race-built integration, native BSD and extended fuzz remain milestone gates.

Trust grammar, independently observed array authorization, session inputs,
cursor interleavings and final traceability remain open. Historical native/fuzz
pairs retain their original sources; final CLI/native/fuzz/artifact acceptance
stays separate. AWS reference and dedicated AMD64 performance remain deferred.
This does not close M1 or claim released C1/C2 equivalence. Published reports
contain booleans; credentials, documents, raw responses and private audit stay in memory.
