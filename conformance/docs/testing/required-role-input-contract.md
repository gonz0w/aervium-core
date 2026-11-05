# Required role and session inputs

Approved scope: IAM-ROLE-001, STS-TRUST-001, STS-SESSION-001 and M1-QUERY-001
in the [Core M1 operation contract](https://github.com/gonz0w/aervium-core/blob/be0ad5326dc224b24007ce1f2c4879dba59177a3/docs/milestones/M1-compatibility-identity/operation-scope.md)
and TDD sections 5 and 7. This follows the maintainer-merged
[role default/upper-limit batch](role-input-boundary-contract.md) and advances
the [supported-input audit](M1-input-coverage-audit-2026-10-05.md).

## Public assertions

`checkRequiredRoleInputs` sends independently signed Query POST requests for
these eight required operation/field pairs. Each field is omitted once and
supplied explicitly empty once; all other operation fields remain valid.

| Operation | Required fields tested | Authenticated client |
| --- | --- | --- |
| CreateRole | RoleName, AssumeRolePolicyDocument | Bootstrap IAM administrator |
| GetRole | RoleName | Bootstrap IAM administrator |
| DeleteRole | RoleName | Bootstrap IAM administrator |
| UpdateAssumeRolePolicy | RoleName, PolicyDocument | Bootstrap IAM administrator |
| AssumeRole | RoleArn, RoleSessionName | Existing IAM user trusted by the known role |

All 16 requests must reach the HTTP transport and return HTTP 400 with the full
ValidationError Query envelope: correct IAM/STS namespace, Sender type, bounded
nonempty message and exact header/XML request-ID correlation. An SDK local
required-field error cannot satisfy these assertions. Requests reuse the pinned
SDK signer and the existing guarded loopback transport, explicit CA, credentials,
region and service scope. IAM uses Version 2010-05-08; STS uses 2011-06-15.
No raw response, submitted document or credential enters the report.

Before requests, a complete account-wide ListRoles MaxItems 1000 must match the
two known original roles, and GetRole must prove the proposed creation name
absent. After every rejection, the complete list must retain exactly those two
roles in order, with every supported field, creation date, immutable ID and
encoded trust text unchanged, no truncation and absent marker. This also excludes
any publicly visible unexpected role allocation at that read.

The helper adds exactly 37 calls on its passing path: two baseline reads,
16 rejected requests, 16 inventory reads and three cleanup requests. It adds
no successful role or session allocation. It is conjoined into the existing
`default-role-fields` and `modeled-session-credentials` cases alongside the prior
boundary helper; existing positive SDK creation/read/trust-update/deletion and
issuance/identity controls remain. Case IDs, names, ordering and report schema
remain unchanged: 161 primary SDK cases and 180 combined cases with diagnostics.

## Failure and ownership

Register cleanup only after proving the creation name absent, before any rejected
write. Cleanup owns that run-prefixed name even if a faulty server allocates it
or a write response is lost. It uses a fresh background context with a 20-second
deadline, deletes only that name (NoSuchEntity is acceptable here), verifies its
absence, then verifies the full original role inventory. No name from a response
is adopted for deletion; a preexisting proposed name fails before cleanup.
Cleanup failure forces a false result, and successful cleanup cannot hide an
original assertion failure. The existing workflow and process finalizers still
remove their own resources and stop the disposable developer process.

`TestRequiredRoleInputsWireAndRestoration` uses independently scripted Query XML
through the actual signer and pinned IAM SDK. Its exact parameter inventories
check all 16 omission/empty requests, endpoint/version, method, content type,
bootstrap/user credential and IAM/STS signing scope. Regressions fail every
accepted invalid request and every changed-trust preservation read, as well as
incomplete baseline, preexisting name, code/status/namespace/request-ID/message
corruption, lost write/issuance responses, canceled preservation read and cleanup
failure. The script enforces exact bounded calls and an uncanceled cleanup
context with a deadline.

```sh
sh tools/go.sh test -race ./internal/probe \
  -run '^TestRequiredRoleInputsWireAndRestoration$' -count=1
make check lint test secrets go-quality
python3 tools/run-local-probe.py --roles --diagnostics \
  --server /absolute/reviewed/aervium-dev
```

Local validation against maintainer-merged Core
`be0ad5326dc224b24007ce1f2c4879dba59177a3` passes all 180 combined cases with
ordinary and race-built Core/client binaries, with ordered IDs/names identical
to the prior role-boundary batch. Audit redaction/pairing, public cleanup,
process shutdown and protected fixture removal pass. Foundation and full Go
quality checks, including bounded fuzzing and BSD cross-builds, pass.

## Acceptance boundaries

Public role preservation cannot prove that rejected AssumeRole requests did not
allocate hidden sessions. Private session allocation/counter injection remains
a separate component/operator acceptance gate. The helper neither repairs
corrupted existing trust nor deletes unknown resources; corruption fails the
case and the isolated process is torn down. It requires an isolated two-role
baseline and does not claim concurrency behavior.

The [role-policy follow-up](required-role-policy-input-contract.md) covers all
required/empty pairs for the four role-policy operations. User/key/user-policy
required inputs, remaining model bounds and combinations remain in the audit.
Historical native/fuzz sources retain their exact candidate identities; the next
native/extended-fuzz batch and final release-candidate gates remain separate.
CLI, reference and dedicated performance acceptance remain open. AWS reference
and AMD64 performance are deferred; no AWS calls, CLI execution, infrastructure
provisioning or M1/C1/C2 acceptance claim is made.

The later [session input boundary batch](session-input-boundary-contract.md)
adds bounded positive controls and raw name/ExternalId/duration/ARN negatives
inside the existing session-current-policy-allow/encoded-role-policy-roundtrip
cases. Its 448-call plan preserves exact known public state and leaves this
required-input helper's 37 requests unchanged. Hidden allocation remains a
separate component/operator gate.
