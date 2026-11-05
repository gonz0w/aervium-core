# Role inline-policy name boundaries

Approved scope: IAM-ROLE-001, IAM-POLICY-001/002, STS-SESSION-001 and
M1-QUERY-001 in the M1 operation contract and TDD. This advances the
[supported-input audit](M1-input-coverage-audit-2026-10-05.md) after the merged
RoleName reference batch. No Core behavior, supported API or dependency changes.

The pinned [IAM model](https://github.com/aws/api-models-aws/blob/a0767ac42e279dfc8b311564c33436f8abfd3031/models/iam/service/2010-05-08/iam-2010-05-08.json)
has verified SHA256
`c1f74d3eda269e4fa2f00b57d57ed19c0e0a6d7fc7c70d4e351e319d178430f9`.
PutRolePolicy, GetRolePolicy and DeleteRolePolicy use `policyNameType`: 1–128
ASCII letters/digits and `_+=,.@-`. ListRolePolicies has no PolicyName input;
its complete collections verify allocation, ordering and removal here.

## Two positive lifecycles

`checkRolePolicyNameLifecycle` requires both original roles, the reader role's
two original names/documents, empty peer policies and usable session GetRole
with complete fields. It proves `_` and the independent 128-character name
containing every allowed punctuation character absent using GetRolePolicy.
Known originals cannot collide with either proposed name.

Only after both absence reads pass does it register fixed-name cleanup. Each
temporary policy is created, fully read/listed and removed in sequence, with
at most three policies present. Its document is the original read allowance
plus a newline, preserving submitted whitespace without adding permissions.
The complete sorted three-policy list and all three exact decoded documents
must survive, alongside complete roles/trust, empty peer policies and authorized
session GetRole. Deletion must succeed, GetRolePolicy must report NoSuchEntity,
and the complete original baseline must return before the second lifecycle.

Cleanup uses a fresh background context with a twenty-second deadline. It
deletes only the two proven-absent names, accepts success or modeled NoSuchEntity,
proves each absent and verifies the complete original baseline. A failed delete
or absence check cannot suppress the other fixed-name cleanup or final baseline
verification. Failed cleanup marks failure; successful cleanup cannot conceal
a failed control. Unknown names and original policies are never repair targets.

The passing lifecycle makes 50 SDK calls: six baseline reads and two absence
reads, two sixteen-call create/seven-read/delete/absence/six-read lifecycles,
then four cleanup/absence calls and six final baseline reads. It allocates two
inline policies sequentially, no user/key/role/session. Every successful primary
response passes the existing 23-operation success-envelope guard. SDK NoSuchEntity
checks retain the documented header-precedence/message-fallback limitations;
independent raw error checking is covered by the separate controls below.

## Forty signed controls

`checkRolePolicyNameRejections` runs only after lifecycle restoration. All
requests target the known existing reader role and use bootstrap or its existing
issued session with actual token forwarding and otherwise valid fields:

| Inputs / operations | Expected result | Requests |
| --- | --- | --- |
| 129 characters, empty, space, `!`, `é`; Put/Get/Delete under both callers | ValidationError / 400 | 30 |
| Absent one/128 names; Get/Delete under bootstrap | NoSuchEntity / 404 | 4 |
| Absent one/128 names; Get/Delete under session | AccessDenied / 403 | 4 |
| Admitted one/128 names; Put under session | AccessDenied / 403 | 2 |

Administrator Put at admitted bounds is the successful SDK lifecycle above.
The existing session has only the known GetRole allowance and cannot manage
inline policies. Developer validation/authorization/lookup ordering is asserted
locally; deferred AWS reference equivalence is not claimed.

Raw form POSTs use explicit credentials, configured IAM region/service, Version
2010-05-08, the pinned signer and guarded loopback transport. Each requires exact
HTTP status and full Query error namespace, Sender/code, bounded nonempty message
and correlated XML/header request ID. Local SDK validation is not execution.

The shared rejection executor adds 292 calls: six initial preservation reads,
40 controls each followed by six reads, then independent six-read verification
under a fresh twenty-second background deadline. It performs no successful
mutation/allocation and never repairs original or unknown state. The extracted
`roleInputsPreserved` uses the same public reads for both helpers; temporary
state adds one document read. Earlier required-role-policy and RoleName helpers
retain their exact requests and 124/698-call bounds.

## Independent evidence and acceptance

The composed batch adds exactly 342 calls inside existing
`session-current-policy-allow` and `encoded-role-policy-roundtrip` cases.
Existing positive/negative operations and ordered 161 SDK / 180 combined reports
remain unchanged. Reports contain booleans and metadata; credentials, documents,
raw responses and private audit capture are not published.

`TestRolePolicyNameLifecycleSDKSequenceAndCleanup` uses an independent exact
50-request oracle, manually ordered temporary collections, distinct submitted
texts and differentiated complete roles through actual pinned SDK signing and
decoding. It rejects preexisting targets, changed role/policy fields, bad list
membership/truncation/markers and absence metadata. Lost responses at every
request and cancellation after ownership require fresh bounded cleanup. A lost
committed write followed by successful deletion cannot hide failure. Failed
cleanup, persistent names and corrupt restored originals fail. Only the fixed
owned names may become cleanup targets.

`TestRolePolicyNameRejectionsWireAndPreservation` extends the shared fixture with
an independent forty-control/292-request oracle. Every control has accepted-input,
wrong-code, lost-response, cancellation and six preservation-corruption cases.
Initial/final state and error namespace/message/correlated IDs are checked.
Context markers require final verification to discard the caller context,
including failed final checks. Preflight tests use explicit valid SDK setup and
reject invalid original inventories or signer/token metadata before transport.

```sh
sh tools/go.sh test -race ./internal/probe -run '^TestRolePolicyName' -count=1
make check lint test secrets go-quality
python3 tools/run-local-probe.py --roles --diagnostics \
  --server /absolute/reviewed/aervium-dev
```

Ordinary and freshly race-built Core/client executions each pass 180/180 against
merged Core `9f0cb9c3711dfbb5e97c448ac072f8d6ab3c9ecf`, with exact ordered
case IDs/names matching the prior RoleName reference batch. Public restoration,
private audit pairing/redaction, shutdown and protected fixture cleanup pass.
Foundation and full local Go quality pass, including ordinary/race scripted
regressions, security analysis, bounded existing fuzzing and BSD cross-builds.
The ordinary probe is restored afterward. Exact Conformance head and required
CI are recorded in the PR.
The [user-policy name follow-up](user-policy-name-boundary-contract.md) adds the
corresponding lifecycles and controls with complete user/key/policy/identity
preservation. Document/session inputs, broader combinations, cursor interleavings and CLI/final native/fuzz/artifact gates remain open. Historical
evidence retains its original sources. AWS reference and dedicated AMD64
performance remain deferred; this does not close M1 or C1/C2.

The [role-document follow-up](role-policy-document-input-contract.md) adds exact
whitespace/Latin-1/escaped-Unicode/maximum text lifecycles and 28 signed malformed
document controls, preserving both roles/trusts, original policies and live
session access. Trust documents, aggregate quotas and broader combinations remain
open; this name helper's 50/292-call inventories are unchanged.
