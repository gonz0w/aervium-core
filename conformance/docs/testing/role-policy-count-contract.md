# Local role inline-policy count cap

Approved scope: IAM-ROLE-001, IAM-POLICY-001/002, IAM-ATOMIC-001,
STS-SESSION-001 and M1-QUERY-001 in the approved M1 design. This extends the
registered [role document/quota helper](role-policy-quota-contract.md), adding
coverage inside the existing session-current-policy-allow and
encoded-role-policy-roundtrip cases. Core, dependencies, API behavior and report
schema stay unchanged. This verifies the documented local ten-policy count cap;
it does not establish an AWS count limit or execute reference calls.

## Independently known baseline and ownership

`checkRolePolicyCount` receives two complete known roles, sorted read/second
policy names and texts, bootstrap credentials and the actual issued session.
Clients, nonempty/distinct role names, original policy inventories, signers and
session token must pass setup. Both documents must be admitted UTF-8 JSON objects
within the raw character/model bounds. Ten copies of the first original plus
the second original must fit the 10,240 non-whitespace character quota; this
includes the proposed eleventh policy and isolates count admission from size.
Seven extra whitespace characters must also fit the first document's model.
These are fixture requirements rather than new server grammar restrictions.

Six public baseline reads require complete ListRoles fields/trusts, exact
reader policy names and both original texts, empty peer policies and usable
session GetRole with complete known fields. Nine GetRolePolicy calls prove
count-00 through count-08 absent before ownership. Fixed names are independent
of returned collections; original or discovered names never become cleanup targets.

## Admission, replacement and reclamation

Eight SDK puts copy the known first allowance to count-00 through count-07,
filling ten slots alongside the two originals. This adds no new permission.
Every successful write requires exact sorted policy names and all submitted
texts, complete original/peer roles and trust, empty peer policies and usable
session access. The complete preservation group grows from seven to fourteen
reads as the eight temporary policies are added.

At capacity, replacing count-00 with the same document and then outer
space/tab/CR/LF must succeed. Exact whitespace survives retrieval and neither
replacement consumes a slot. Four signed IAM POST controls propose count-08:

| Document at full count | Bootstrap response | Issued session response |
| --- | --- | --- |
| Known valid allowance, still within aggregate size | LimitExceeded / 409 | AccessDenied / 403 |
| Scalar `0`, invalid policy grammar | MalformedPolicyDocument / 400 | AccessDenied / 403 |

Every request uses Version 2010-05-08 and the independently known caller; session
requests forward the actual token. Strict status, IAM namespace, Sender/code,
bounded nonempty message and correlated XML/header request ID must pass, followed
by fourteen complete preservation reads. This checks local authorization-before-
grammar-before-count ordering. Unexpected acceptance or changed state fails.

Deleting count-00 requires success, explicit NoSuchEntity and thirteen
preservation reads. Putting count-08 then succeeds with fourteen reads, proving
one slot was reclaimed. At most eight temporary policies coexist with the two
originals. Original policies/trusts are never replaced, and no role, user, key
or session is allocated.

## Cleanup, request bounds and regressions

Cleanup registers before the first write. A fresh twenty-second background
context attempts Delete/Get for all nine fixed names, accepting deletion or
NoSuchEntity and requiring absence. All eighteen stages run despite earlier
cleanup failure, then the six original preservation reads. Lost committed writes,
cancellation, persistent policies, denied cleanup and changed originals cannot
become a pass. Only independently proven absent fixed names are deleted.

Passing execution adds 251 calls: six baseline and nine ownership reads, eight
fill groups totaling 92 calls, two fifteen-call replacement groups, four
fifteen-call signed controls, fifteen delete/absence/preservation calls,
fifteen reclaimed-slot calls and twenty-four cleanup/final reads. Eleven accepted
puts use nine owned names. Existing 63-call document lifecycle, 208-call rejection
and 120-call size quota plans remain unchanged; the role document/quota/count
portion now totals 642 calls. Ordered 161 SDK / 180 combined report entries stay
unchanged.

`TestRolePolicyCountSDKSequenceAndCleanup` constructs an independent 251-request
oracle with literal names, exact documents and sorted inventories. Real SDK
signing/decoding checks forms, endpoint/path, versions, callers and session tokens.
Parallel synthetic cases cover every request loss, post-ownership cancellation,
all preexisting names, lost committed first/last-fill/reclaimed writes, committed
accepted overflow, failed deletion absence, exact policy fields/collections/
markers, both roles' fields/trusts and all four signed error corruptions. Early
cleanup responses reconstruct independently planned committed fixed-name writes.
Every remaining cleanup stage and original reads run after earlier cleanup
failure. Preflight regressions reject invalid clients, inventories, credentials,
JSON/UTF-8/raw characters, aggregate room and model overflow before transport.

## Focused validation and remaining acceptance

```sh
sh tools/go.sh test ./internal/probe -run '^TestRolePolicyCount' -count=1
sh tools/go.sh test -race ./internal/probe -run '^TestRolePolicyCount' -count=1
sh tools/go.sh run-tool staticcheck ./internal/probe
make check lint test secrets
python3 tools/run-local-probe.py --roles --diagnostics \
  --server /absolute/reviewed/aervium-dev
```

Focused ordinary/race tests, related role policy/name/required-input regressions,
static analysis and all forty foundation regressions pass. One ordinary local
SDK/operator execution passes 180/180 against reviewed Core
`ce4e3918435d71a95add7929a708a74ed37ffb43`, preserving the preceding user-count
batch's exact ordered inventory. Restoration, audit pairing/redaction, shutdown
and protected fixture cleanup pass.
Required self-hosted CI records its exact signed head. Full local Go quality,
race-built integration, native BSD and extended fuzz remain milestone checks.

Broader grammar, session inputs, cursor interleavings and final traceability
remain open. Historical native/fuzz evidence retains its source pair; final
CLI/native/fuzz/artifact acceptance remains separate. AWS reference and dedicated
AMD64 performance remain deferred. This does not close M1 or claim released
C1/C2 equivalence. Credentials, documents, responses and private audit captures
stay in memory; published reports contain booleans.
