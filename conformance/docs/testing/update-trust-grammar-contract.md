# Trust replacement grammar and restoration

The later [trust array authorization follow-up](trust-array-authorization-contract.md)
adds independent principal/ExternalId/statement decisions, complete usable fresh
sessions and paired SDK/raw denials. Its 228-call plan and bounded original-trust
restoration remain separate from the unchanged grammar admission plan below.
Historical native/fuzz evidence retains its source pairs.

Approved scope: IAM-ROLE-001, STS-TRUST-001, STS-SESSION-001,
IAM-POLICY-002, IAM-ATOMIC-001 and M1-QUERY-001 in the approved M1 contract/TDD.
This extends the registered trust replacement helper after the
[user](user-policy-grammar-contract.md) and [role](role-policy-grammar-contract.md)
inline-policy grammar batches. Core, dependencies, public API behavior and report
schema stay unchanged. Restricted grammar and authorization/error ordering here
are local assertions, not AWS reference observations.

## Independently known source and baseline

`checkUpdateTrustGrammar` receives two complete known roles, sorted read/second
original policy names/texts, bootstrap credentials, the actual issued session and
the original reader trust. Setup requires nonempty/distinct names, signers/token,
a known same-account reader role ARN and decoded reader trust equal to the supplied
original. The generator accepts only the fixture's canonical single Allow grant
for sts:AssumeRole to one same-account user ARN. It keeps that exact principal;
these setup restrictions are not additional server grammar rules.

Every candidate and the restoration text must fit the model and 2,048-character
non-whitespace trust quota. This isolates grammar from size. Six public baseline
reads require complete ListRoles fields/trusts, both original reader policies,
empty peer policies and usable session GetRole with complete known fields.
Restoration registers before the first attempted replacement. No role, user, key,
policy or session is allocated, and no discovered resource/text becomes a target.

## Five admitted replacements

| Submitted form | Public assertion |
| --- | --- |
| Original direct-user grant with Id/Sid metadata | Optional metadata admitted and retrieved exactly |
| Array Actions with uppercase matching and duplicated known AWS principal | Supported arrays/case-insensitive action admission |
| Statement array with two identical direct-user entries | Duplicate entries admitted, distinct from duplicate JSON keys |
| Original grant with StringEquals/ExternalId array | Supported condition array admitted |
| Previous conditional grant with outer space/tab/CR/LF | Exact whitespace survives replacement and retrieval |

The first three forms retain the same direct-user authority. ExternalId conditions
narrow it; no principal is added. Each successful update requires all six complete
public reads with only the reader trust text changed. Exact encoded trust survives
both ListRoles and the existing session's GetRole, including percent-encoded spaces.
Role IDs/names/ARNs/paths/dates/Description/duration, peer trust, both original
policy texts/names and empty peer policy inventory remain independently equal.

The existing session must remain usable while trust is narrowed. This checks
preservation rather than fresh AssumeRole decisions for each array member or
ExternalId value; those remain separate acceptance gaps. The smaller default trust
quota also means this batch makes no independent 64/65-statement-limit claim.

## Twenty-seven malformed replacements under two callers

Each malformed document replaces the known reader trust under bootstrap and the
actual issued session. The fixtures cover:

- Empty Statement array, unknown root key, duplicate Version and Effect keys.
- Unsupported trust Resource, NotPrincipal, wildcard Action and null Action member.
- Empty/null-containing AWS arrays, wildcard AWS, Service and Federated principals.
- Foreign-account root, same-account role and role-session principals.
- StringLike, unsupported condition key, empty Condition, null-containing ExternalId
  array, numeric ExternalId, invalid characters and adjacent one-character length.
- Lowercase Effect, unsupported Version, null Sid and null Id.

Bootstrap requires MalformedPolicyDocument/400; the session requires
AccessDenied/403 and forwards its actual token. Signed IAM POST uses Version
2010-05-08 and requires exact status, namespace, Sender/code, bounded nonempty
message and correlated XML/header request ID. Each response is followed by the
six complete public reads requiring the last accepted conditional whitespace trust
and all preserved state/session fields. This checks atomic rejection and local
authorization-before-grammar ordering. Unexpected acceptance or altered state fails.

## Bounded restoration and independent regressions

A fresh twenty-second background finalizer submits only the independently supplied
original trust to the known probe-owned reader. It then attempts the six original
preservation reads even if the restoration write fails. Lost/committed writes,
caller cancellation, failed restoration, changed roles/policies or persistent trust
cannot become a pass after cleanup. Original inline policies and peer trust are
never rewritten; resources are never deleted to repair an assertion.

Passing execution adds 426 calls: six initial reads, five seven-call admitted
replacement groups, fifty-four seven-call signed control/preservation groups,
then one original restoration and six final reads. Earlier 55-call document
lifecycle, 208-call rejection and 83-call trust-quota plans remain unchanged;
the replacement document/quota/grammar portion totals 772 calls. Ordered 161 SDK /
180 combined report entries stay unchanged inside session-current-policy-allow
and encoded-role-policy-roundtrip.

`TestUpdateTrustGrammarSDKSequenceAndCleanup` supplies an independent 426-request
oracle, literal forms, full known roles/policies and independently encoded expected
trust snapshots. Real SDK signing/decoding checks every form, endpoint/path,
version, signer and session token. Parallel faults cover every request loss and
post-ownership cancellation, lost first/final writes, SDK denial, full role/trust/
policy and collection/marker corruption, all 54 signed controls' acceptance/code/
status/namespace/request-ID/message corruptions and failed final restoration.
Original-state reads remain required after earlier restoration failure. Preflight
regressions cover clients, inventories, signer/token setup, source trust matching,
canonical direct-user source, same-account role ARN and document fixture room.

## Focused validation and remaining gates

```sh
sh tools/go.sh test ./internal/probe -run '^TestUpdateTrustGrammar' -count=1
sh tools/go.sh test -race ./internal/probe -run '^TestUpdateTrustGrammar' -count=1
sh tools/go.sh run-tool staticcheck ./internal/probe
make check lint test secrets
python3 tools/run-local-probe.py --roles --diagnostics \
  --server /absolute/reviewed/aervium-dev
```

Targeted ordinary/race tests, related trust replacement/quota and role-policy
preservation regressions, static analysis and forty foundation regressions pass.
One ordinary SDK/operator execution passes 180/180 against reviewed Core
`ce4e3918435d71a95add7929a708a74ed37ffb43`, preserving the preceding user-grammar
batch's exact ordered inventory. Restoration, audit pairing/redaction, shutdown
and protected fixture cleanup pass. Required focused self-hosted CI records
its exact signed head. Full local quality, race-built integration, native BSD and
extended fuzz remain deliberate milestone checks.

Creation grammar, independently observed array/condition authorization, remaining
session inputs, cursor interleavings and final traceability stay open. Historical
native/fuzz pairs retain their source heads; final CLI/native/fuzz/artifact acceptance
remains separate. AWS reference and dedicated AMD64 performance remain deferred.
This does not close M1 or claim released C1/C2 equivalence. Credentials, documents,
raw responses and private audit stay in memory; published reports contain booleans.
