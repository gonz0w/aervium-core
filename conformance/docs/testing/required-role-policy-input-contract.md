# Required role-policy inputs

Approved scope: IAM-ROLE-001, STS-SESSION-001 and M1-QUERY-001 in the
[Core M1 operation contract](https://github.com/gonz0w/aervium-core/blob/be0ad5326dc224b24007ce1f2c4879dba59177a3/docs/milestones/M1-compatibility-identity/operation-scope.md)
and TDD sections 5 and 7. This follows maintainer-merged Conformance #57's
[required role/session inputs](required-role-input-contract.md) and advances the
[supported-input audit](M1-input-coverage-audit-2026-10-05.md).

## Public assertions

`checkRequiredRolePolicyInputs` sends independently signed Query POST requests
with each required field omitted once and supplied explicitly empty once:

| Operation | Required fields tested |
| --- | --- |
| PutRolePolicy | RoleName, PolicyName, PolicyDocument |
| GetRolePolicy | RoleName, PolicyName |
| ListRolePolicies | RoleName |
| DeleteRolePolicy | RoleName, PolicyName |

Each of the 16 requests supplies all other fields with independently known valid
values and authenticates using the existing bootstrap administrator. Put targets
the known read policy, so missing/empty documents test rejected replacement.
Delete inputs target the known policy when PolicyName is present, so incorrect
admission cannot pass while silently deleting an original. Raw signed requests
reach the transport despite SDK local required-field validation. Each response
must be HTTP 400 and pass the complete ValidationError envelope predicate:
IAM namespace, Sender type, bounded nonempty message and correlated header/XML
request ID. IAM Version 2010-05-08, existing region/service signing scope and the
pinned signer/guarded explicit-CA loopback transport remain unchanged.

Before the first request and after every rejection, six public reads require:

1. Complete account-wide ListRoles MaxItems 1000 matches both known roles in order,
   including immutable IDs, dates, duration, optional Description and encoded
   trust text; no truncation or marker is admitted.
2. ListRolePolicies for the main role, with omitted MaxItems, returns exactly the
   two ordered original names, false IsTruncated and absent Marker.
3. GetRolePolicy for each original returns exact role/name and URL-decoded
   submitted document text. Synthetic fixtures use distinct texts for the two
   policies to detect accidental copying/replacement.
4. ListRolePolicies MaxItems 1000 on the peer role remains empty, untruncated and
   without a marker.
5. The existing issued session authenticates GetRole and returns every original
   main-role field. This checks current authorization as well as usable token
   forwarding; no new session is issued.

Passing execution adds 124 calls: six initial reads, 16 rejected requests each
followed by six preservation reads, and six final reads. It performs no successful
mutation and adds no user/key/role/policy/session resource. The helper is conjoined
into the existing `session-current-policy-allow` (STS-SESSION-001) and
`encoded-role-policy-roundtrip` (IAM-ROLE-001) cases, preserving their original
assertions. Existing case IDs/names/order and report schema remain unchanged:
161 primary SDK cases and 180 combined cases with diagnostics. Original positive
policy installation, round trip, pagination, live deny/removal and cleanup
controls remain in the workflow. Credentials, documents and raw responses stay
in memory; reports contain case booleans only.

## Failure and final verification

Only register final verification after the complete initial state and live
session checks pass. Final verification repeats the six reads using a fresh
background context with a 20-second deadline, so lost responses or caller
cancellation cannot suppress verification. Each verification stops at its first
failed assertion; calls are bounded, and a failing final check makes the helper
false. Successful final verification cannot hide a failed original assertion.

The helper owns no new name and never deletes or overwrites an original or an
unknown policy to repair corruption. Existing public workflow finalizers still
own known role/policy/user cleanup, then the operator stops the disposable Core
process and checks fixture removal. Unexpected state fails the report even when
process teardown subsequently removes it. This is isolated sequential execution,
not a concurrency or hidden-state assertion.

`TestRequiredRolePolicyInputsWireAndPreservation` supplies independent Query XML
through the actual signer and pinned IAM SDK. Exact parameter inventories check
all omissions/empty values, Action/Version, loopback endpoint, POST content type,
IAM signing scope, administrator/issued-session signer and actual session token.
Regressions corrupt each of the six initial and final assertions, every invalid
request's status and all six preservation assertions after each rejection. Error
code/status/namespace/message/request-ID corruption, lost Put/Delete responses
and canceled document reads fail with bounded independent final verification.

```sh
sh tools/go.sh test -race ./internal/probe \
  -run '^TestRequiredRolePolicyInputsWireAndPreservation$' -count=1
make check lint test secrets go-quality
python3 tools/run-local-probe.py --roles --diagnostics \
  --server /absolute/reviewed/aervium-dev
```

Local validation against maintainer-merged Core
`be0ad5326dc224b24007ce1f2c4879dba59177a3` passes 180/180 combined cases with
ordinary and race-built Core/client binaries. Ordered case IDs/names match the
prior required-role/session batch. Public restoration, audit redaction/pairing,
process shutdown and protected fixture removal pass. Foundation and full Go
quality checks, including bounded existing fuzzing and BSD cross-builds, pass.

## Acceptance boundaries

The [role-name reference follow-up](role-name-reference-boundary-contract.md)
reuses these six preservation reads for 98 separate controls across seven
operations under bootstrap/session credentials. Extraction leaves this helper's
exact sixteen requests, order, 124-call bound and final verification unchanged.

The [user-policy follow-up](required-user-policy-input-contract.md) covers its
required/empty inputs. User/key inputs, remaining model bounds and combinations
remain open in the audit. Public role/policy/session reads cannot
inspect private session allocation or other hidden state; documented component
and operator gates remain separate. Historical native/fuzz records retain their
exact candidate identities. Batch native/extended-fuzz verification after code
batches and candidate selection; final release-candidate, CLI/reference/artifact
and dedicated performance gates remain open. AWS reference and AMD64 performance
remain deferred. No CLI execution, AWS calls, provisioning or M1/C1/C2 acceptance
claim is made.
