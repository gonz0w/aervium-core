# Required user and access-key inputs

Approved scope: IAM-USER-001, IAM-KEY-001, STS-IDENTITY-001 and M1-QUERY-001
in the [Core M1 operation contract](https://github.com/gonz0w/aervium-core/blob/be0ad5326dc224b24007ce1f2c4879dba59177a3/docs/milestones/M1-compatibility-identity/operation-scope.md)
and TDD sections 5 and 7. This follows maintainer-merged Conformance #59's
[required user-policy batch](required-user-policy-input-contract.md) and advances
the [supported-input audit](M1-input-coverage-audit-2026-10-05.md).

## Public assertions

`checkRequiredUserKeyInputs` sends independently signed Query POST requests
with each required field omitted once and supplied explicitly empty once:

| Operation | Required fields tested |
| --- | --- |
| CreateUser | UserName |
| DeleteUser | UserName |
| UpdateAccessKey | AccessKeyId, Status |
| DeleteAccessKey | AccessKeyId |

All ten requests authenticate as the existing bootstrap administrator and retain
known valid values for other supplied fields. CreateUser retains the known valid
Path; its proposed name is always omitted/empty, so no valid creation name is
sent or owned. Key requests provide the probe user's optional UserName explicitly;
Update's valid Status is Inactive when AccessKeyId is missing/empty, or the first
known key ID is supplied when Status is missing/empty. Every request must reach
HTTP despite SDK-local required validation, return HTTP 400 and satisfy the full
ValidationError envelope: IAM namespace, Sender type, bounded nonempty message
and exact XML/header request-ID correlation. IAM Version 2010-05-08 and the
pinned signer/guarded explicit-CA loopback transport remain unchanged.

The helper runs after the second probe key is created and the explicit deny is
removed. Both known keys must have complete valid creation fields, Active status
and distinct IDs before requests. It constructs an explicit pinned STS client
from each returned key/secret, with the same guarded transport, region and loopback
STS endpoint; no session or resource is allocated.

Two bounded public snapshots precede the initial verification:

- GetUserPolicy reads only the known bootstrap-admin name on the known bootstrap
  user, checking user/name and decoded valid JSON. Its exact document becomes the
  preservation baseline, without claiming private factory-template equivalence.
- ListAccessKeys on bootstrap must contain exactly the known authenticating key,
  with matching user/ID, Active status, valid UTC date, no truncation/marker. Only
  that known key's public date is captured; it need not equal the user creation
  date. No returned name or ID drives a new walk, write or deletion.

Before requests, after every rejection and during final verification, ten public
reads require:

1. Complete ListUsers MaxItems 1000 matches both known users and every supported
   field/date/ID, with exact order and no truncation/marker.
2. ListAccessKeys for the probe user retains both original active keys' complete
   metadata, order and dates, with no truncation/marker.
3. ListAccessKeys on bootstrap retains the single known active key and captured
   date, with no truncation/marker.
4. Probe ListUserPolicies/GetUserPolicy preserve only read and its exact submitted
   text; bootstrap ListUserPolicies/GetUserPolicy preserve only bootstrap-admin
   and its captured text. All lists must be complete/untruncated/unmarked.
5. Omitted-name GetUser under the first probe key returns the complete known user,
   proving its live read-policy authorization remains usable.
6. GetCallerIdentity under each probe key succeeds with the independently expected
   account/user ID/ARN. Checking both secrets through public authentication prevents
   a rotation credential routing error from hiding behind unchanged list metadata.

Passing execution adds 132 calls: two snapshots, ten initial reads, ten rejected
requests each followed by ten preservation reads, and ten final reads. It adds
no successful mutation or user/key/policy/role/session allocation. The helper is
conjoined into existing `omitted-name-second-key-rotation`, `two-key-limit`
(IAM-KEY-001) and `delete-conflict` (IAM-USER-001) cases, preserving their original
creation/limit/conflict assertions. IDs/names/order and JSON schema remain unchanged:
161 primary SDK cases, 180 combined cases with diagnostics. Original success,
status changes, deactivation/revocation, rotation and teardown controls remain.
Credential/secret/document data stays in memory; reports contain booleans only.

## Failure and independent final verification

Register final verification only after both snapshots and all initial reads pass.
A fresh background context with a 20-second deadline repeats the ten reads after
lost responses or caller cancellation. Each verification stops at its first
failed assertion; final failure forces false, while final success cannot conceal
an earlier failure. No paginator or retry expands the request bound.

The helper owns no new name and never mutates originals or unknown resources to
repair a failed assertion. In particular, a faulty CreateUser response cannot
supply a new cleanup target. Unexpected allocations or changes fail public
inventory checks and the report; existing public workflow finalizers own their
known probe-user keys/policies/user, followed by mandatory disposable process and
fixture teardown. A canceled outer workflow can fail its public cleanup; process
teardown remains mandatory. This is isolated sequential behavior, not a concurrent
write, hidden allocation or global expiry/quota assertion.

`TestRequiredUserKeyInputsWireAndPreservation` supplies independent Query XML
through the actual signer and pinned IAM/STS SDKs. It checks all ten exact
omission/empty parameter inventories, retained Path/status/target values, versions,
endpoints, signing scope, bootstrap/first/second key selection and absent tokens.
Synthetic bootstrap key and user dates deliberately differ. Regressions fail
bootstrap policy snapshot corruption, wrong key user/ID/status/date/marker/
truncation, every accepted invalid request, each of ten initial/final properties
and every preservation property after each rejection. Envelope corruption, lost
Create/Update/Delete responses, canceled key reads and canceled second-key
identity checks still require independent bounded verification.

The [optional IAM user target follow-up](optional-user-key-target-contract.md)
shares this public snapshot/preservation executor while preparing a separate
twenty-request inventory. The required-field helper and regression retain all
ten original requests and the exact 132-call bound; the added target helper has
its own 242-call sequence and independent final verification.

```sh
sh tools/go.sh test -race ./internal/probe \
  -run '^TestRequiredUserKeyInputsWireAndPreservation$' -count=1
make check lint test secrets go-quality
python3 tools/run-local-probe.py --roles --diagnostics \
  --server /absolute/reviewed/aervium-dev
```

Local validation against maintainer-merged Core
`be0ad5326dc224b24007ce1f2c4879dba59177a3` passes 180/180 combined cases with
ordinary and race-built Core/client binaries. Ordered IDs/names match the prior
user-policy batch. Public restoration, audit redaction/pairing, process shutdown
and protected fixture removal pass. Foundation and full Go quality checks,
including bounded existing fuzzing and BSD cross-builds, pass.

## Required-input inventory and remaining acceptance

Together with the preceding role/session, role-policy and user-policy helpers,
this covers all 29 required operation/field pairs in the approved subset: 58
missing/empty signed rejections across 17 operations. Six operations have no
required operation fields in that subset. This count excludes protocol-level
Action/Version and unsupported model fields, and does not claim every optional
empty/default value, model bound, input combination or reference observation.

Remaining model/optional input bounds, cursor isolation/interleavings and
field/reference traceability stay in the audit. Public preservation cannot inspect
hidden state; component/operator gates remain separate. Historical native/fuzz
records retain exact candidates. Batch the next local native/extended-fuzz checks
at an intentional candidate boundary; final release-candidate, CLI/reference/
artifact and dedicated performance gates remain open. AWS reference and AMD64
performance remain deferred. No CLI/AWS execution, provisioning or M1/C1/C2
acceptance claim is made.
