# User inline-policy name boundaries

Approved scope: IAM-USER-001, IAM-KEY-001, IAM-POLICY-001/002,
STS-IDENTITY-001 and M1-QUERY-001 in the M1 operation contract and TDD.
This advances the [supported-input audit](M1-input-coverage-audit-2026-10-05.md)
after the merged role-policy name batch. No Core behavior, supported API or
dependency changes.

The pinned [IAM model](https://github.com/aws/api-models-aws/blob/a0767ac42e279dfc8b311564c33436f8abfd3031/models/iam/service/2010-05-08/iam-2010-05-08.json)
has verified SHA256
`c1f74d3eda269e4fa2f00b57d57ed19c0e0a6d7fc7c70d4e351e319d178430f9`.
PutUserPolicy, GetUserPolicy and DeleteUserPolicy use `policyNameType`: 1–128
ASCII letters/digits and `_+=,.@-`. ListUserPolicies has no PolicyName input;
its complete collections verify allocation, ordering and removal here.

## Two positive lifecycles

`checkUserPolicyNameLifecycle` runs after the explicit deny has been removed
and the second probe key is Active. Two snapshots capture only the independently
known bootstrap-admin policy document and bootstrap key date, following the
[existing user/key contract](required-user-key-input-contract.md).
The complete baseline requires both known users, both Active probe keys,
the bootstrap key, the exact original read and bootstrap-admin names/documents,
omitted-name user GetUser with complete fields, and both probe-key STS identities.

It proves `_` and the independent 128-character name containing every allowed
punctuation character absent using GetUserPolicy. The only expected original
probe policy is read; no discovered name becomes a mutation target. Only after
both absence reads pass does the helper register fixed-name cleanup.
Each temporary policy is put, fully read/listed and removed in sequence,
with at most two probe-user policies present. Its document is the original read
allowance plus a newline, preserving submitted whitespace without adding
permissions. The complete sorted two-policy list and both exact decoded documents
must survive alongside all original users/keys, bootstrap policy and usable
GetUser/STS identities. Deletion must succeed, GetUserPolicy must report
NoSuchEntity, and the complete original baseline must return before the next
lifecycle.

Cleanup uses a fresh background context with a twenty-second deadline. It
deletes only the two proven-absent names, accepts success or modeled NoSuchEntity,
proves each absent and verifies the complete original baseline. A failed delete
or absence check cannot suppress the other fixed-name cleanup or final baseline
verification. Failed cleanup marks failure; successful cleanup cannot conceal
a failed control. Unknown names and original policies are never repair targets.

The passing lifecycle makes 76 SDK calls: two snapshots, ten baseline reads and
two absence reads, two twenty-four-call put/eleven-read/delete/absence/ten-read
lifecycles, then four cleanup/absence calls and ten final baseline reads.
It allocates two inline policies sequentially, no user/key/role/session.
Every successful primary response passes the existing 23-operation success-envelope
guard. SDK NoSuchEntity checks retain documented header-precedence/message-fallback
limitations; independent raw error checking is covered separately below.

## Forty signed controls

`checkUserPolicyNameRejections` runs only after lifecycle restoration. All
requests target the existing probe user and use bootstrap or its first existing
Active key with otherwise valid fields:

| Inputs / operations | Expected result | Requests |
| --- | --- | --- |
| 129 characters, empty, space, `!`, `é`; Put/Get/Delete under both callers | ValidationError / 400 | 30 |
| Absent one/128 names; Get/Delete under bootstrap | NoSuchEntity / 404 | 4 |
| Absent one/128 names; Get/Delete under ordinary user | AccessDenied / 403 | 4 |
| Admitted one/128 names; Put under ordinary user | AccessDenied / 403 | 2 |

Administrator Put at admitted bounds is the successful SDK lifecycle above.
The probe user can read itself and manage its keys, but cannot manage inline
policies. Developer validation/authorization/lookup ordering is asserted locally;
deferred AWS reference equivalence is not claimed.

Raw form POSTs use explicit credentials, configured IAM region/service, Version
2010-05-08, the pinned signer and guarded loopback transport. Each requires exact
HTTP status and full Query error namespace, Sender/code, bounded nonempty message
and correlated XML/header request ID. Local SDK validation is not execution.

The shared rejection executor adds 462 calls: two snapshots, ten initial reads,
40 controls each followed by ten reads, then independent ten-read verification
under a fresh twenty-second background deadline. It performs no successful
mutation/allocation and never repairs original or unknown state.
The extracted `userKeyBaseline` uses identical snapshot/read inventories in both
helpers; temporary state adds one document read. Earlier required-user/key,
optional-user/key, key-boundary and existing-UserName helpers retain their exact
requests and 132/242/198/605-call bounds.

## Independent evidence and acceptance

The composed batch adds exactly 538 calls inside existing
omitted-name-second-key-rotation, two-key-limit and delete-conflict cases.
Existing positive/negative operations and ordered 161 SDK / 180 combined reports
remain unchanged. Reports contain booleans and metadata; credentials, documents,
raw responses and private audit capture are not published.

`TestUserPolicyNameLifecycleSDKSequenceAndCleanup` uses an independent exact
76-request oracle, manually ordered temporary collections, distinct submitted
texts and differentiated public key dates through actual pinned SDK signing and
IAM/STS decoding. It rejects preexisting targets, changed user/key/policy/identity
fields, bad list membership/truncation/markers and absence metadata. Lost responses
at every request and cancellation after ownership require fresh bounded cleanup.
A lost committed write followed by successful deletion cannot hide failure.
Failed cleanup, persistent names and corrupt restored originals fail. Only the
fixed owned names may become cleanup targets.

`TestUserPolicyNameRejectionsWireAndPreservation` extends the shared fixture with
an independent forty-control/462-request oracle. Every control has accepted-input,
wrong-code/status/namespace/ID, lost-response, cancellation and ten preservation-
corruption cases. Initial/final state and error message/correlated IDs are checked.
Context markers require final verification to discard the caller context,
including failed final checks. Preflight tests use explicit valid SDK setup and
reject invalid inventories, credentials or missing clients before transport.

```sh
sh tools/go.sh test -race ./internal/probe -run '^TestUserPolicyName' -count=1
make check lint test secrets go-quality
python3 tools/run-local-probe.py --roles --diagnostics \
  --server /absolute/reviewed/aervium-dev
```

Ordinary and freshly race-built Core/client executions each pass 180/180 against
merged Core `9f0cb9c3711dfbb5e97c448ac072f8d6ab3c9ecf`, with exact ordered
case IDs/names matching the prior role-policy name batch. Public restoration,
private audit pairing/redaction, shutdown and protected fixture cleanup pass.
Foundation and full local Go quality pass, including ordinary/race scripted
regressions, security analysis, bounded existing fuzzing and BSD cross-builds.
The ordinary probe is restored afterward. Exact Conformance head and required
CI are recorded in the PR. The [document-input follow-up](user-policy-document-input-contract.md)
adds user-policy character/length checks with the same complete baseline.
Role/trust documents, session inputs, broader combinations, cursor interleavings
and CLI/final native/fuzz/artifact gates remain open. Historical
evidence retains its original sources. AWS reference and dedicated AMD64
performance remain deferred; this does not close M1 or C1/C2.
