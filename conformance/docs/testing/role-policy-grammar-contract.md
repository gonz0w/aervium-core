# Role inline-policy grammar and statement boundary

Approved scope: IAM-ROLE-001, IAM-POLICY-001/002, IAM-ATOMIC-001,
STS-SESSION-001 and M1-QUERY-001 in the approved M1 operation contract/TDD.
This extends the registered role document helper after the
[count-cap batch](role-policy-count-contract.md). Core, dependencies, public API
behavior and report schema stay unchanged. All ordering and the 64-statement
bound below are local developer assertions, not AWS reference observations.

## Baseline, documents and preservation

`checkRolePolicyGrammar` receives two independently known roles, sorted read/second
original policies, bootstrap credentials and the actual issued session. Clients,
nonempty/distinct names, signers/token and original UTF-8 JSON objects must pass
setup. Every proposed document, including 65 statements, must fit the model and
10,240-character aggregate together with the originals. Setup validates raw
characters and sizes, not the server's grammar. A malformed original fixture
cannot substitute for real public preservation reads.

Six baseline calls check complete ListRoles fields/trusts, exact reader policy
names and both original texts, empty peer policies and the session's complete
GetRole. GetRolePolicy proves grammar-input absent before ownership. No returned
name becomes a cleanup target. The originals and trust documents are never
replaced or repaired.

Five successful SDK puts reuse that one fixed name:

| Submitted form | Public assertion |
| --- | --- |
| Statement object with string Action/Resource | Compact explicit editing deny is admitted and retrieved exactly |
| Id/Sid metadata, array Actions with uppercase matching and duplicate wildcard Resources | Supported arrays/case-insensitive action matching are admitted |
| Statement array containing two identical entries | Duplicate statement entries are admitted, distinct from duplicate JSON keys |
| Array of exactly 64 compact deny statements | Local accepted statement maximum, independent of aggregate size |
| Same 64 entries with outer space/tab/CR/LF | Replacement and exact whitespace preservation at the statement maximum |

The documents deny only PutRolePolicy or DeleteRolePolicy, which the original
session cannot perform. They add no permission and leave GetRole access usable.
Every accepted write requires seven public reads: complete roles/trusts, exactly
grammar-input/read/second with every exact text, empty peer policies and complete
session GetRole. At most three reader policies coexist. No role/user/key/session
is allocated. The array admission check alone does not independently demonstrate
which deny-array member matched an authorization decision.

## Seventeen signed grammar rejections

Each malformed document replaces the known grammar-input target under bootstrap
and the actual issued session. The documents cover:

- Adjacent 65-statement overflow and empty Statement array.
- Unknown root key, duplicate Version and duplicate statement Effect keys.
- Unsupported identity Condition, NotAction, NotResource and Principal.
- Action array with null and Resource array with a numeric member.
- Unsupported partial action glob and a same-account wildcard role ARN.
- Lowercase Effect, unsupported Version, null Sid and null Id.

Bootstrap requires MalformedPolicyDocument/400; the session requires
AccessDenied/403 and forwards its actual token. Each signed IAM POST uses Version
2010-05-08 and requires exact status, namespace, Sender/code, bounded nonempty
message and correlated XML/header request ID. Seven full preservation reads
then require the previous 64-statement whitespace text, both originals, roles/
trusts, empty peer policies and session access. This checks atomic replacement
rejection and local authorization-before-grammar ordering. Unexpected acceptance
or state corruption cannot pass after successful cleanup.

## Cleanup and independent regression evidence

Cleanup registers before the first write. A fresh twenty-second background
context attempts Delete/Get for grammar-input, accepts removal or NoSuchEntity,
requires absence, and checks the six original reads even after failed removal/
absence. Only this independently proven absent name is owned. Lost committed
writes, cancellation, denied cleanup and persistent or changed state retain failure.

Passing execution adds 327 calls: six baseline and one ownership read, five
eight-call admission/replacement groups, thirty-four eight-call signed control/
preservation groups and eight cleanup/final reads. Earlier 63 document-lifecycle,
208 document-rejection, 120 aggregate-quota and 251 count-cap plans remain unchanged;
the document/quota/count/grammar portion now totals 969 calls. Ordered 161 SDK /
180 combined report entries remain unchanged inside session-current-policy-allow
and encoded-role-policy-roundtrip.

`TestRolePolicyGrammarSDKSequenceAndCleanup` supplies an independent 327-request
oracle, separately literal documents, known complete fields and exact inventories.
Real SDK signing/decoding verifies every form, endpoint/path, version, caller and
session token. Parallel fault cases cover every request's loss and post-ownership
cancellation, preexisting ownership, lost committed first/final writes, SDK denial,
complete policy and both role/trust fields, collections/markers, and all 34 signed
error acceptance/code/status/namespace/request-ID/message corruptions. Cleanup
and final reads remain mandatory after an earlier cleanup error. Preflight tests
reject invalid clients, role/policy inventories, credentials, JSON/UTF-8/raw
characters, aggregate room and model overflow before transport.

## Focused validation and remaining gates

```sh
sh tools/go.sh test ./internal/probe -run '^TestRolePolicyGrammar' -count=1
sh tools/go.sh test -race ./internal/probe -run '^TestRolePolicyGrammar' -count=1
sh tools/go.sh run-tool staticcheck ./internal/probe
make check lint test secrets
python3 tools/run-local-probe.py --roles --diagnostics \
  --server /absolute/reviewed/aervium-dev
```

New ordinary/race regressions, related role document/quota/count/name/required-input
tests, static analysis and forty foundation regressions pass. One ordinary
SDK/operator run passes 180/180 against reviewed Core
`ce4e3918435d71a95add7929a708a74ed37ffb43`, preserving the preceding role-count
batch's exact ordered inventory. Restoration, audit pairing/redaction, shutdown
and protected fixture cleanup pass. Required self-hosted focused CI
records its exact signed head. Full local Go quality, a second race integration,
native BSD and extended fuzz remain deliberate milestone checks.

User/trust grammar, independently observed array authorization, session inputs,
cursor interleavings and final traceability remain open. Historical native/fuzz
evidence retains its source pair; final CLI/native/fuzz/artifact acceptance is
separate. AWS reference and dedicated AMD64 performance remain deferred. This
batch does not close M1 or establish released C1/C2 equivalence. Published reports
contain booleans; credentials/documents/raw responses/private audit remain in memory.

The later [role-session array authorization batch](role-array-authorization-contract.md)
adds independent membership/deny decisions after replacing both known allowances.
Its 350-call plan restores both supplied original texts and verifies complete
state/access; this grammar batch's 327 calls and historical evidence stay unchanged.
User/trust grammar and their array decisions have separate documented follow-ups.
