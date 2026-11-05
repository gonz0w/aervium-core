# AssumeRole session input boundaries

Approved scope: STS-SESSION-001, STS-IDENTITY-001, STS-TRUST-001,
IAM-ROLE-001, IAM-ATOMIC-001 and M1-QUERY-001 in the approved M1 contract/TDD.
This adds public wire input controls to the required-input/default/duration
batches. Core, dependencies, public API behavior and report schema stay unchanged.
These are local assertions, not AWS service observations or released equivalence.

## Source and fixture setup

The existing pinned STS model blob `60e76ae03170e9990997c55aad690ac989547ca6`
was decoded and independently verified against recorded SHA-256
`794c8b2142e3a65bc6cc7922005eb85d6b71b02353fef03c0f395e8f902ee2d0`.
Its name and ExternalId lengths are 2–64 and 2–1,224; ARN length is 20–2,048.
Its duration shape range is 900–129,600. The approved local M1 contract instead
caps supported role/session duration at 43,200, and this known reader permits
7,200. These controls distinguish fixture/approved local limits from the wider
model range; they do not claim that AWS rejects the same durations or ARN forms.
No AWS service calls occur. Required omitted/empty name/ARN inputs and the public
43,200-second role/session positive control remain separately covered.

`checkSessionInputBoundaries` receives complete independently known source user/
Active key, the actual source and retained-session credentials, two known roles,
exact read/second texts and the retained session name. Setup requires guarded
clients/factories, matching source credentials with no source token, complete
same-account user/role fields, canonical direct-source-user trust, canonical
GetRole grants, known 7,200-second reader maximum, complete retained credentials
and no collision between known roles and the three absent-ARN controls. These
canonical restrictions describe this fixture, not additional API grammar rules.

Eleven public baseline reads preserve complete roles/trusts, exact reader policy
names/texts, empty peer policies, retained GetRole, complete source user/Active
key metadata, empty source policies and both independently known STS identities.
They run initially and after every successful control or rejected request. Trust,
policies, user and key are never changed or repaired.

## Three admitted SDK controls

| Session control | Independent result |
| --- | --- |
| Name a_ (2), ExternalId z_ (2), omitted duration | Complete fresh credentials and identity; default 3,600-second expiration |
| Name 64 including supported punctuation, ExternalId 1,224 including supported punctuation, duration 900 | Complete minimum-duration credentials/identity |
| Repeat the same 64-character name, omit ExternalId, duration 7,200 | Complete role-maximum credentials/identity; all credential fields stay distinct |

Each result requires modeled credentials, exact role-ID/session-name/account
relationships, zero PackedPolicySize, absent unsupported fields and expiration
within the client-observed call interval plus the intended lifetime. Key IDs,
secrets and tokens must differ from source/retained credentials and every earlier
result. Actual returned credentials reach both client factories, then authenticate
complete GetCallerIdentity and GetRole reads before original baseline verification.
The direct-user trust is unconditional: ExternalId length/pattern admission is
isolated from matching. Existing trust-array controls separately test conditional
ExternalId matching; the [conditional boundary follow-up](trust-array-authorization-contract.md)
now adds matching and deny precedence at the 2/1224-character boundaries.

## Thirty-two signed negative controls

Every input reaches the STS HTTP transport through the actual source signer,
Version 2011-06-15 and no session token; no SDK local validation can satisfy it.
Each changes one field of a known valid 900-second request:

- Six name controls: 1/65 characters, space, slash, non-ASCII and NUL.
- Seven ExternalId controls: present-empty, 1/1,225 characters, space,
  unsupported punctuation, non-ASCII and NUL.
- Ten duration controls: present-empty, 899, reader maximum plus one,
  local global maximum plus one, zero/negative, nonnumeric, fractional,
  trailing space and integer overflow.
- Six malformed/nonlocal/non-role ARNs: 19/2,049 characters, known user ARN,
  foreign account, unsupported partition and malformed account.
- Three admitted absent same-account role ARNs: 1/64-character names and
  a 512-character path. These reach NoSuchEntity/404 rather than validation.

The first 29 require ValidationError/400; the last three require NoSuchEntity/404.
All require exact STS namespace, Sender/code/status, bounded nonempty message
and correlated XML/header request IDs before all eleven preservation reads.
Public preservation cannot prove that rejected requests allocated no hidden
session. Counter/allocation acceptance remains a separate component/operator gate.

## Failure, final verification and independent tests

After the initial baseline, a fresh twenty-second background finalizer is
registered before any issuance. It verifies original public state after failure
or cancellation, without adopting returned names or repairing unknown resources.
Outer known-role deletion/process teardown owns all three successful sessions
and any ambiguous lost issuance response. No new user/key/role/policy is allocated.
A failed original assertion remains failed even after final verification succeeds.

Passing execution adds 448 calls: eleven initial reads, three fourteen-call
successful issuance/usability/preservation groups, 32 twelve-call raw rejection/
preservation groups and eleven final reads. Existing ordered 161 SDK / 180
combined report entries stay unchanged inside session-current-policy-allow and
encoded-role-policy-roundtrip. Earlier helpers retain their exact request plans.

`TestSessionInputBoundariesSDKWireAndPreservation` supplies independent literal
inputs, complete result/state XML and the 448-request oracle. It verifies exact
parameters, IAM/STS versions/endpoints, callers/tokens, credential forwarding and
bounded fresh final context. Parallel faults cover every request loss/cancellation,
first/last lost issuance response, nil returned clients, each credential/expiry/
identity field, reuse against source/retained/prior sessions, complete role/trust/
policy/user/key/identity corruption, collections/order/markers, all 32 raw error
envelopes and final verification failure. Forty-one setup modes fail before transport.

## Focused validation and remaining gates

```sh
sh tools/go.sh test ./internal/probe -run '^TestSessionInputBoundaries' -count=1
sh tools/go.sh test -race ./internal/probe -run '^TestSessionInputBoundaries' -count=1
sh tools/go.sh run-tool staticcheck ./internal/probe
make check lint test secrets
python3 tools/run-local-probe.py --roles --diagnostics \
  --server /absolute/reviewed/aervium-dev
```

New focused ordinary/race, related regressions, affected-package analysis and
forty foundation tests pass. One ordinary SDK/operator run passes 180/180 against
clean reviewed Core `ce4e3918435d71a95add7929a708a74ed37ffb43`, preserving the
role-array batch's exact ordered report inventory. Audit pairing/redaction,
shutdown and protected fixture cleanup pass. Required focused self-hosted CI
records its exact signed head. Full/native/extended-fuzz
checks remain deliberate milestone gates; historical source pairs retain their scope.

The conditional boundary follow-up adds matching coverage; hidden issuance
allocation and final traceability stay open. CLI/native/fuzz/artifact acceptance is separate.
AWS reference and dedicated AMD64 performance remain deferred. This does not close
M1 or establish C1/C2 equivalence. Reports contain booleans; credentials, raw
responses, documents and private audit remain in memory.
