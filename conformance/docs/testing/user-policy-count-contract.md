# Local user inline-policy count cap

Approved scope: IAM-USER-001, IAM-KEY-001, IAM-POLICY-001/002,
IAM-ATOMIC-001, STS-IDENTITY-001 and M1-QUERY-001 in the approved M1 design.
This extends the registered [user quota helper](user-policy-quota-contract.md)
and existing user/key preservation cases. Core, dependencies, API behavior and
report schema remain unchanged.

The implemented developer contract has a local ten-inline-policy count cap.
[AWS's published quotas](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html)
describe inline policies as constrained by aggregate size rather than a count
limit. This batch verifies the documented local cap and its preservation behavior;
it does not claim an AWS count limit or execute AWS reference calls.

## Complete baseline and fixed ownership

`checkUserPolicyCount` receives two independently known users, both Active probe
keys, bootstrap credentials and the original five-action read/key allowance.
Clients, user names, key fields/statuses, distinct signers and document inputs
must pass setup. The original document must be an admitted UTF-8 JSON object
within the model, and the original plus ten proposed temporary documents must
fit the 2,048 non-whitespace aggregate quota. This proves an eleventh policy would
still fit the character quota and isolates the count boundary.

Two public snapshots establish only the known bootstrap-admin document and
bootstrap key date. Ten baseline reads require complete users, both probe keys,
the bootstrap key, exact probe/bootstrap policy names and texts, omitted-name
GetUser and STS identity under both probe keys. Ten GetUserPolicy calls prove
count-00 through count-09 absent on the known probe user before any mutation.
All fixed names must be absent; no discovered name becomes a cleanup target.

Temporary policies are compact explicit Deny documents for iam:PutUserPolicy
on `*`. They add no permission, retain the already-denied editing action and
leave the original GetUser/key allowance unchanged. The first integration
attempt exposed that duplicating the full five-action original eleven times
would exceed the character quota; the final fixture instead preserves that
original exactly and uses compact temporary documents. The synthetic oracle
also uses the actual five-action shape.

## Fill, replacement, rejection and reclamation

Nine sequential SDK puts fill count-00 through count-08 alongside the original
read policy. Each put requires the exact sorted names and every original/
temporary text plus complete user/key/bootstrap/identity state. Baseline reads
grow from eleven to nineteen as temporary policies are added.

Two successful replacements at ten policies submit the same count-00 document
and then outer space/tab/CR/LF around it. Exact whitespace survives retrieval;
replacement does not consume a new slot. Originals are never replaced.

Four signed IAM POST controls propose count-09 while all ten slots are occupied:

| Submitted document | Bootstrap response | Probe-user response |
| --- | --- | --- |
| Valid compact document, still within aggregate character quota | LimitExceeded / 409 | AccessDenied / 403 |
| Scalar `0`, within the model but invalid policy grammar | MalformedPolicyDocument / 400 | AccessDenied / 403 |

Every request uses Version 2010-05-08 and the independently known signer.
Exact HTTP status, IAM namespace, Sender/code, bounded nonempty message and
correlated XML/header request ID must pass, then all nineteen full-state reads.
This establishes local authorization-before-grammar-before-count ordering.
Unexpected acceptance or altered state fails even after cleanup.

DeleteUserPolicy removes count-00, GetUserPolicy requires its absence, and
eighteen reads verify the nine surviving policies and complete original state.
Putting count-09 then succeeds with nineteen preservation reads: deletion
released exactly one slot. At most nine temporary policies are live, alongside
the one original. No user, key, role or session is allocated.

## Bounded cleanup and independent regressions

Cleanup registers before the first write. A fresh twenty-second background
context attempts Delete/Get for all ten fixed names, accepting successful
deletion/NoSuchEntity and requiring absence. Every removal/absence stage runs
despite earlier failure, followed by the ten original preservation reads.
Only names independently proven absent are owned; original/bootstrap policies
and unknown names are never repaired or deleted. Lost committed writes, caller
cancellation, denied cleanup, persistent policies or changed originals cannot
become a pass.

Passing execution adds 356 calls: twelve snapshot/baseline reads, ten ownership
reads, nine put/preservation groups totaling 144 calls, two twenty-call
replacement groups, four twenty-call signed controls, twenty deletion/absence/
preservation calls, twenty reclaimed-slot calls and thirty cleanup/final reads.
Existing 182-call size-quota and other helper plans remain unchanged. Wiring
strengthens omitted-name-second-key-rotation, two-key-limit and delete-conflict
inside the existing user/key preservation conjunction. Ordered 161 SDK / 180
combined report inventories remain unchanged.

`TestUserPolicyCountSDKSequenceAndCleanup` independently constructs the complete
356-request oracle, fixed name ordering and expected documents. Actual SDK/STS
signing and decoding check forms, endpoints, versions and signers. Parallel
synthetic cases cover every request's loss, post-ownership cancellation,
preexisting names, lost committed fills/reclamation, accepted overflow, complete
user fields, policy/key/identity corruption, collections/markers and all four raw
error/status/namespace/ID/message controls. Cleanup responses reflect independently
planned committed writes; every remaining cleanup stage and final original reads
remain mandatory after earlier failure. Twenty-five preflight scenarios reject
invalid clients, users, keys/statuses, credentials, JSON/UTF-8/raw characters,
aggregate room and model overflow before transport.

## Focused validation and remaining acceptance

```sh
sh tools/go.sh test ./internal/probe -run '^TestUserPolicyCount' -count=1
sh tools/go.sh test -race ./internal/probe -run '^TestUserPolicyCount' -count=1
sh tools/go.sh run-tool staticcheck ./internal/probe
make check lint test secrets
python3 tools/run-local-probe.py --roles --diagnostics \
  --server /absolute/reviewed/aervium-dev
```

Final ordinary/race count tests, related user policy/key regressions and static
analysis pass. Corrected ordinary SDK/operator integration passes 180/180 against
reviewed Core `ce4e3918435d71a95add7929a708a74ed37ffb43`, preserving the preceding
creation-quota batch's exact ordered case inventory. Restoration, audit pairing/
redaction, shutdown and protected fixture cleanup pass. The PR records its exact
signed head and required focused self-hosted CI. Full local quality, native BSD,
race-built integration and extended fuzz are not repeated for this leaf change.

Role count-cap coverage, broader grammar, session inputs, cursor interleavings
and final traceability remain open. Historical native/fuzz pairs retain their
original sources; final CLI/native/fuzz/artifact acceptance stays separate.
AWS reference and dedicated AMD64 performance remain deferred. This does not
close M1 or establish released C1/C2 equivalence. Credentials, documents, raw
responses and private audit captures stay in memory; published reports contain
booleans.
