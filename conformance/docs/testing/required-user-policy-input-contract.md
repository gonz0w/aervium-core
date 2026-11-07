# Required user-policy inputs

Approved scope: IAM-USER-001, IAM-POLICY-001/002, STS-IDENTITY-001 and
M1-QUERY-001 in the [Core M1 operation contract](https://github.com/gonz0w/aervium-core/blob/be0ad5326dc224b24007ce1f2c4879dba59177a3/docs/milestones/M1-compatibility-identity/operation-scope.md)
and TDD sections 5 and 7. This follows the maintainer-merged
[required role-policy batch](required-role-policy-input-contract.md) and advances
the [supported-input audit](M1-input-coverage-audit-2026-10-05.md).

## Public assertions

`checkRequiredUserPolicyInputs` sends independently signed Query POST requests
with each required field omitted once and supplied explicitly empty once:

| Operation | Required fields tested |
| --- | --- |
| PutUserPolicy | UserName, PolicyName, PolicyDocument |
| GetUserPolicy | UserName, PolicyName |
| ListUserPolicies | UserName |
| DeleteUserPolicy | UserName, PolicyName |

All 16 requests authenticate as the existing bootstrap administrator and supply
known valid values for other fields. Put and Delete target the installed deny
policy when PolicyName is supplied. This protects the original deny text and
its live effect rather than attempting a new allocation. Each request must reach
HTTP despite SDK local required-field validation, return HTTP 400, and satisfy
the complete ValidationError envelope predicate: IAM namespace, Sender type,
bounded nonempty message and correlated XML/header request ID. The existing
pinned signer, IAM Version 2010-05-08, region/service scope and guarded explicit-CA
loopback transport remain unchanged. No raw responses or credentials enter reports.

Bootstrap has the known bootstrap-admin policy. Before initial verification,
GetUserPolicy reads only that known name on the independently known bootstrap
user. The response must carry the correct user/name and decode to valid JSON;
its exact public document becomes the preservation baseline. No response supplies
a new name to walk, mutate or delete. This checks preservation of the observed
bootstrap document, not independent equivalence to a private factory template.

Before the first rejected request and after each rejection, nine public reads
require:

1. Complete ListUsers MaxItems 1000 matches both known bootstrap/probe users in
   order, retaining every supported field, IDs and dates without truncation/marker.
2. ListAccessKeys for the probe user returns exactly the original active key's
   known metadata with no truncation/marker. Secret material is not list output.
3. ListUserPolicies returns exactly deny/read in order, no truncation/marker;
   GetUserPolicy for both returns exact user/name and decoded submitted text.
4. Bootstrap ListUserPolicies returns exactly bootstrap-admin with no
   truncation/marker, and GetUserPolicy retains its captured name/document.
5. The original user key's omitted-name GetUser remains AccessDenied/403 with
   the complete SDK error predicate, proving the explicit deny still applies.
6. The same key's GetCallerIdentity succeeds with the expected account/user ID/ARN,
   proving usable authentication and the identity exemption despite that deny.

The helper makes 179 calls on its passing path: one bootstrap document read,
nine initial reads, 16 rejected requests each followed by nine preservation
reads, and nine final reads. It performs no successful mutation and adds no
user/key/policy/role/session resource. It is conjoined into existing
`get-caller-bypasses-policy-deny` (STS-IDENTITY-001) and `first-policy-page`
(IAM-PAGE-001) cases, retaining the original identity/page/pagination assertions.
Case IDs/names/order and report schema remain unchanged: 161 primary SDK cases,
180 combined cases with diagnostics. Positive policy installation, exact-resource
allow, explicit deny, identity exemption, pagination and deletion remain in the
workflow. Submitted documents and credentials stay in memory.

## Failure and independent final verification

Register final verification only after the bootstrap snapshot and all initial
checks pass. The finalizer repeats nine reads with a fresh background context
and a 20-second deadline after lost responses or cancellation. Verification stops
at its first failed assertion; final failure forces false, while final success
cannot hide an earlier failure. Calls are bounded without SDK paginators or retries.

No new resource name is owned. Never overwrite/delete an original or unknown
policy to repair a failed assertion. The existing public workflow finalizer owns
probe-user key/policy/user cleanup; the operator then tears down the disposable
process and verifies protected fixture removal. A canceled workflow can fail its
outer public cleanup, but process/fixture teardown remains mandatory. Unexpected
state fails the report even if subsequent teardown removes it. This is sequential
isolated behavior, not concurrency or hidden-state evidence.

`TestRequiredUserPolicyInputsWireAndPreservation` uses independent Query XML
through the real signer and pinned IAM/STS SDKs. It requires exact omitted/empty
field inventories, known targets/documents, endpoints/versions, POST content type,
IAM/STS signing scope, administrator/user credentials and absent session token.
Regressions fail every accepted invalid request and all nine preservation
properties after each rejection, as well as each initial/final property. Snapshot
user/name/JSON corruption, error code/status/namespace/message/request-ID damage,
lost Put/Delete responses and canceled document reads also fail with bounded
independent verification. No Core package or private store is imported.

```sh
sh tools/go.sh test -race ./internal/probe \
  -run '^TestRequiredUserPolicyInputsWireAndPreservation$' -count=1
make check lint test secrets go-quality
python3 tools/run-local-probe.py --roles --diagnostics \
  --server /absolute/reviewed/aervium-dev
```

Local validation against maintainer-merged Core
`be0ad5326dc224b24007ce1f2c4879dba59177a3` passes 180/180 combined cases with
ordinary and race-built Core/client binaries. Ordered IDs/names match the prior
role-policy batch. Public restoration, audit redaction/pairing, process shutdown
and protected fixture removal pass. Foundation and full Go quality checks,
including bounded existing fuzzing and BSD cross-builds, pass.

## Acceptance boundaries

The [user/key follow-up](required-user-key-input-contract.md) completes required
omission/empty inputs in the approved subset. Other model/optional bounds and
combinations remain in the audit. Public preservation cannot inspect hidden state; component
and operator gates remain separate. Historical native/fuzz sources retain exact
candidate identities. Batch native/extended-fuzz validation after code batches and
candidate selection; final release-candidate, CLI/reference/artifact and dedicated
performance gates remain open. AWS reference and AMD64 performance remain
deferred. No CLI/AWS execution, provisioning or M1/C1/C2 acceptance claim is made.
