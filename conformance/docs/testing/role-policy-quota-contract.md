# Role aggregate inline-policy quota

Approved scope: IAM-ROLE-001, IAM-POLICY-001/002, IAM-ATOMIC-001,
STS-SESSION-001 and M1-QUERY-001 in the approved M1 design. This adds public
quota checks after the existing [role document inputs](role-policy-document-input-contract.md),
without changing Core, SDK dependencies, API behavior or report schema.

[AWS's published IAM quotas](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html)
(checked 2026-10-06) specify a 10,240-character aggregate inline-policy limit per
role and exclude whitespace. The implemented M1 default matches that published
limit. Authorization-before-quota/error ordering below is a local contract,
not an AWS reference observation. The separate local ten-policy count cap is
not reached or established as an AWS limit by this batch.

## Independently known baseline

`checkRolePolicyQuota` receives two known roles, sorted read/second original
policy names/texts, bootstrap credentials and the existing issued session.
The first original is a UTF-8 JSON object beginning with `{` and has no Id;
both originals must be JSON objects. The generator needs space for a third
copy within the aggregate quota and the 131,072-character document model.
These are fixture setup requirements, not additional server grammar rules.
Invalid clients, signers/tokens, role/policy inventories or owned-name collisions
fail before transport.

Six public reads require complete ListRoles fields, exact reader policy names
and both original texts, an empty peer policy collection and the existing
session's complete GetRole. Role IDs, account/path-bound ARNs, dates, trust text,
Description, duration and omitted unsupported fields survive. GetRolePolicy
then proves quota-input and quota-spill absent on the known reader role.
No discovered name becomes a mutation or cleanup target. Cleanup registers
before any write, including a request expected to reject.

## Admission, replacement and reclamation

A copy of the known read allowance gains only inert Id metadata made from
literal `é`. Both original policies contribute to the aggregate. Counting uses
raw Unicode characters, excluding only space, tab, CR and LF; UTF-8 bytes are
separate. Each `é` contributes one character and two bytes. Generated documents
and encoded responses fit the existing model and 1-MiB transport limits.

| Sequence | Public assertion |
| --- | --- |
| Put quota-input for an aggregate of 10,239 characters | Success and complete exact original/temporary state |
| Replace to reach exactly 10,240 characters | Accepted maximum and exact retrieved text |
| Repeat the full-limit replacement | Success: replacement excludes the previous copy's size |
| Replace with outer space/tab/CR/LF around the full-limit text | Success and exact whitespace preservation; quota unchanged |
| Delete quota-input | Success, explicit absence and complete original baseline |
| Put quota-spill at the full aggregate limit | Success: deletion released capacity |
| Delete quota-spill | Success, explicit absence and complete original baseline |

Each put has seven complete preservation reads: the six-read baseline with one
extra exact temporary-policy Get. The inventory must be exactly the owned name,
read and second in sorted order, non-truncated and without a marker. Both known
roles/trusts, both original texts, peer inventory and usable session GetRole
survive. Each deletion has explicit NoSuchEntity and the six original reads.
Original policies and trust documents are never replaced or repaired.

## Six signed quota/authorization controls

Three valid over-capacity requests each run under bootstrap and the actual
issued session:

- Absent quota-input creation with a 10,241-character proposed aggregate.
- Existing quota-input replacement from full capacity to 10,241 characters.
- Absent quota-spill creation while quota-input fills capacity.

The overflow documents individually fit below 10,240 characters; rejection
therefore tests aggregate size rather than a single-document limit. Bootstrap
requires LimitExceeded/409; the session requires AccessDenied/403 because its
allowance cannot manage inline policies. Every signed IAM POST uses Version
2010-05-08 and forwards the actual session token when applicable. Exact status,
IAM namespace, Sender/code, bounded nonempty message and correlated XML/header
request ID must pass. Original or full-capacity state is read after each response.
Unexpected acceptance or corruption fails even after successful cleanup.

## Cleanup, request bounds and independent regressions

A fresh twenty-second background finalizer attempts Delete/Get for both owned
names, accepting successful deletion/NoSuchEntity and requiring absence. All
four stages run even when an earlier stage fails, followed by original-state
verification. Lost writes, caller cancellation, cleanup failure and persistent
policies cannot become a pass. Only fixed names proven absent are deleted;
unknown/original policies and roles remain outside cleanup ownership.

Passing execution adds 120 calls: six baseline plus two absence reads, two
seven-call initial signed controls, four eight-call full-capacity signed
controls, five eight-call put/preservation controls, two eight-call delete/
absence/preservation controls and ten cleanup/final reads. Five successful
puts use two sequential owned names; at most three reader policies are expected
live. No role, user, key or session is allocated. Existing SDK error-code
header precedence/message fallback and success-envelope limits remain.

`TestRolePolicyQuotaSDKSequenceAndCleanup` supplies an independent 120-request
oracle, with separately computed ASCII-original/Latin-1 character totals and
an original second policy containing whitespace. Actual SDK signing/decoding
checks every form, caller, service scope and session token. It covers every
request's loss, post-ownership cancellation, denied SDK successes, policy fields,
collections/markers, both roles' complete fields, all six error corruptions,
preexisting names, lost committed writes, faulty accepted overflow and cleanup
failures. Other owned cleanup stages and final reads remain mandatory after an
earlier cleanup error. Independent synthetic subtests run in parallel.
Preflight regressions cover invalid inventories, credentials, JSON/UTF-8/Id,
aggregate room and model room before any request. Earlier helper plans remain
unchanged.

The quota helper composes after the original 63-call document lifecycle and
208-call rejection batch: 391 calls inside existing
session-current-policy-allow and encoded-role-policy-roundtrip cases. Ordered
161 SDK / 180 combined case inventories remain unchanged. Credentials, documents,
raw responses and private audit captures stay in memory; reports contain booleans.

## Focused local evidence and remaining acceptance

```sh
sh tools/go.sh test ./internal/probe -run '^TestRolePolicyQuota' -count=1
sh tools/go.sh test -race ./internal/probe -run '^TestRolePolicyQuota' -count=1
make check lint test secrets
# Optional local broad focused lane; the required PR job derives its own diff.
make go-focused FILES='internal/probe/role_policy_document_inputs.go internal/probe/role_policy_document_inputs_test.go'
python3 tools/run-local-probe.py --roles --diagnostics \
  --server /absolute/reviewed/aervium-dev
```

New quota ordinary/race regressions and related role document/name/required-input
regressions pass. One ordinary SDK/operator execution passes 180/180 against
reviewed Core `ce4e3918435d71a95add7929a708a74ed37ffb43`, preserving the exact
ordered ID/name inventory from the preceding user-quota batch. Restoration,
audit pairing/redaction, process shutdown and protected fixture cleanup pass.
The PR records its exact signed head and required focused self-hosted CI.
Full local Go quality, a second race-built integration run, native BSD and
extended fuzz are not repeated for this leaf-only change.

Trust quotas, local policy-count limits, broader grammar, session inputs, cursor
interleavings and final traceability remain open. Historical native/fuzz evidence
retains its source pair; final CLI/native/fuzz/artifact acceptance stays separate.
AWS reference and dedicated AMD64 performance remain deferred. This batch does
not close M1 or claim released C1/C2 equivalence.

## Local count-cap follow-up

The [role policy-count helper](role-policy-count-contract.md) adds 251 independent
calls after this unchanged 120-call size quota batch. It fills ten policies,
replaces at capacity, distinguishes count/grammar/authorization errors and
reclaims a slot while preserving both roles/trusts, originals and session access.
It owns nine proven-absent names; fresh cleanup attempts every Delete/Get stage.
The earlier source/evidence and helper bounds remain unchanged.
