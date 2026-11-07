# Optional IAM user targets

Approved scope: IAM-USER-001, IAM-KEY-001, IAM-POLICY-001, STS-IDENTITY-001
and M1-QUERY-001 in Core's [M1 operation contract](https://github.com/gonz0w/aervium-core/blob/be0ad5326dc224b24007ce1f2c4879dba59177a3/docs/milestones/M1-compatibility-identity/operation-scope.md)
and TDD sections 5 and 7. This follows the required user/key and role-session
target batches, with no expansion of the approved API subset.

## Twenty signed target rejections

`checkOptionalUserKeyTargets` runs after both probe keys are created and the
explicit deny is removed. The existing read policy permits GetUser and all four
key actions on the probe user's exact ARN. It sends raw independently signed
POSTs for each of GetUser, CreateAccessKey, ListAccessKeys, UpdateAccessKey and
DeleteAccessKey under both bootstrap and first-probe-key credentials:

| Supplied UserName | Bootstrap expectation | Ordinary-user expectation |
| --- | --- | --- |
| Explicitly empty | ValidationError / HTTP 400 | ValidationError / HTTP 400 |
| Known absent probe-derived name | NoSuchEntity / HTTP 404 | AccessDenied / HTTP 403 |

These are restricted developer expectations, not frozen AWS error spelling or
authorization/existence ordering. Missing-target authorization is checked before
existence for the ordinary caller, whose policy grants only the original user's
ARN. Empty UserName must never become omitted-name default selection. Every
response requires full IAM XML namespace, Sender/code, bounded nonempty message
and exact XML/header request-ID correlation. Version 2010-05-08, explicit region,
credentials, guarded transport and POST encoding remain mandatory.

Update supplies the original first key's ID and valid Inactive status; Delete
supplies the same existing ID. This detects incorrect default selection or
key-ID-based target bypass. Create and List supply no additional fields. Every
UserName is present; this batch adds no omission request. Existing SDK positive
explicit/default target controls, key rotation/status/revocation and the
role-session explicit-target lifecycle remain separate and unchanged.

## Complete public preservation

The batch shares only the public snapshot/verification executor with
`checkRequiredUserKeyInputs`; their request inventories are prepared separately.
The required batch retains its ten raw requests and exact 132-call bound.
Both batches independently establish their baseline:

- Capture decoded valid JSON for the fixed known bootstrap-admin policy, with
  exact known user/policy names. This is a preservation baseline rather than a
  private factory-template assertion.
- Capture the UTC date of the single independently known authenticating bootstrap
  key; require its exact user/ID, Active status and complete unmarked inventory.
- Require both probe keys' complete Active creation fields and distinct IDs.

Ten initial reads, ten reads after every rejection and ten final reads preserve:
the full exact two-user inventory and all modeled fields/dates; both Active probe
keys; the single Active bootstrap key/date; read/bootstrap policy names and exact
documents; omitted-name GetUser under the first probe credential; and exact user
identity under each probe credential. Complete ListUsers also proves that the
proposed missing name stays absent. No server-returned name drives new reads,
writes or deletion. All lists must match complete membership/order with no
truncation or marker.

Passing execution adds 242 calls: two snapshots, ten initial reads, twenty raw
rejections each followed by ten public reads, and ten final reads. It performs
no successful write, allocation, repair or deletion and owns no new resource.
It is conjoined with the required batch into existing rotation, two-key-limit
and delete-conflict cases, preserving their original assertions, ordered 161 SDK /
180 combined cases and JSON schema.

Final verification is registered after the snapshots and complete initial
baseline. It uses a fresh background context with a twenty-second deadline after
failure, lost responses or caller cancellation, stopping at the first failed
read. It cannot conceal an earlier failure or repair originals/unknown state.
Existing public workflow finalizers and disposable process/fixture teardown
remain mandatory; canceled outer cleanup can fail. Hidden retained allocation,
concurrent writers and global quota/expiry state remain separate operator gates.

## Independent fixtures and local evidence

`TestOptionalUserKeyTargetsWireAndPreservation` uses independent synthetic Query
XML through the pinned signer/SDK and shared fixture transport, with its own
twenty-request oracle. It checks all action/target/ID/status parameters, versions,
endpoints, signing scope, bootstrap versus ordinary credential selection and
absent session tokens. Regressions corrupt snapshots, every initial/final public
property, each preservation property after all twenty negatives, accepted
requests, code/status/namespace/request-ID relationships, lost responses and
caller cancellation. Every raw request has its own lost/canceled response check.
The original required-field test still verifies its original ten requests and
132-call sequence. No Core imports, private state, sockets or AWS calls occur.

Local ordinary and race-built Core/client SDK/operator execution each pass
180/180 with unchanged ordered IDs/names versus the role-session target batch on
reviewed Core `be0ad5326dc224b24007ce1f2c4879dba59177a3`. Foundation and full
local Go quality checks, including race regressions, bounded existing fuzz targets
and BSD cross-builds, pass; exact required PR CI is recorded separately. Responses, credentials, documents and audit
records stay private; reports contain case booleans. Historical native/fuzz
records retain exact sources. Other model bounds, combinations, cursor
isolation/interleavings, CLI, reference and final-candidate/native/fuzz/artifact
gates remain open. AWS reference and dedicated AMD64 performance remain deferred;
no M1 or C1/C2 acceptance claim is made.
