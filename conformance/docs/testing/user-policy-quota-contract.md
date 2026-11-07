# User inline-policy aggregate quota

The later [local count-cap follow-up](user-policy-count-contract.md) adds a
separate 356-call helper after this unchanged 182-call size-quota plan in the
user/key workflow. It fills ten policies, replaces at capacity, distinguishes
count/grammar/authorization errors and reuses a freed slot, with complete state
preservation and bounded cleanup. Its compact temporary denies add no permission;
the original five-action allowance remains exact. Focused local/CI validation
follows the merged policy; historical evidence below keeps its original pair.

Approved scope: IAM-USER-001, IAM-KEY-001, IAM-POLICY-001/002,
STS-IDENTITY-001 and M1-QUERY-001 in the M1 operation contract and TDD.
This follows the [supported-input audit](M1-input-coverage-audit-2026-10-05.md)
and the document-character batches. No Core behavior, API, dependency or report
schema change.

The approved developer contract limits all inline policies on a user to 2,048
non-whitespace characters. The [AWS quota reference](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html)
(public documentation checked 2026-10-06) also describes an aggregate 2,048-character
user inline-policy limit with whitespace excluded. This is distinct from the
pinned policyDocumentType model maximum of 131,072 raw characters and the local
ten-policy cap. This batch exercises local public behavior, not live AWS quota
or normalized error-order observations. No AWS API calls occur.

## Owned names and complete baseline

`checkUserPolicyQuota` receives independently known original users, two Active
probe keys and the original read allowance. `userQuotaDocuments` requires a valid
UTF-8 JSON object beginning with `{`, no original Id, enough aggregate room for a
second allowance and enough model-length room for all decorated documents.
These are fixture setup requirements, not additional server grammar rules.

The unchanged `userKeyBaseline` takes two public snapshots of the known
bootstrap-admin document and bootstrap key date. Ten reads require both complete
users, both probe keys, the bootstrap key, exact probe/bootstrap policy inventories
and documents, omitted-name user GetUser and STS identity under both probe keys.
GetUserPolicy proves quota-input and quota-spill absent before ownership. Both
names are fixed and scoped to the known probe user; no returned/discovered policy
name becomes a mutation or cleanup target. Cleanup registers before any request
that could write, including a request expected to reject.

## Admission, replacement and reclamation

All generated documents copy the original executable allowance, adding only
inert Id metadata made from literal `é`. The generator counts raw Unicode
characters, excluding only space, tab, LF and CR, independently of UTF-8 bytes.
Each non-whitespace `é` contributes one character and two bytes. This makes byte
accounting errors observable through the public API. Documents and response bodies
fit the existing model and 1-MiB transport limits.

| Sequence | Required assertion |
| --- | --- |
| Create quota-input with a total aggregate of 2,047 characters | SDK success and complete exact original/temporary state |
| Replace it to reach exactly 2,048 characters | Accepted aggregate maximum, exact document retrieval |
| Submit the same full-limit replacement again | Success: the previous document's size is excluded from the new total |
| Replace with the full-limit document plus outer space/tab/CR/LF | Success and exact whitespace preservation; non-whitespace quota unchanged |
| Delete quota-input | SDK success, explicit absence and complete original baseline |
| Create quota-spill with the full-limit copy | Success: deleting the first copy released its quota |
| Delete quota-spill | SDK success, explicit absence and complete original baseline |

Every successful put requires eleven public reads: the ten-read baseline with
one extra exact temporary-policy Get. The policy list must be exactly the owned
name followed by read, with complete non-truncated/no-marker fields; both texts
must match independently submitted originals. All users, three key metadata
records, bootstrap policies and both live key identities survive. Each deletion
requires explicit NoSuchEntity and the ten original reads. Neither original nor
bootstrap policies are replaced or repaired.

## Six signed quota/authorization controls

Three valid over-capacity attempts each run under bootstrap and the first
ordinary probe key:

- Initial absent quota-input creation: original plus new document totals 2,049
  characters, although the new document individually is below 2,048 characters.
- Existing quota-input replacement at full capacity: proposed aggregate 2,049;
  the original whitespace-decorated full-limit text must survive rejection.
- Absent quota-spill creation while quota-input fills capacity: one extra small
  copy of read would overflow; both existing documents and exact inventory survive.

Bootstrap requires LimitExceeded/409; ordinary-user requests require
AccessDenied/403 because that user's allowance cannot manage inline policies.
Authorization-before-quota behavior is a local contract assertion. These are
valid policy documents, unlike the preceding malformed-document controls.

Every signed IAM POST uses Version 2010-05-08 and the explicit guarded loopback
client. Exact HTTP status, IAM namespace, Sender/code, bounded nonempty message and
correlated XML/header request ID must pass. Each response is followed by the full
expected original or full-capacity baseline. No successful rejected mutation or
allocation is expected. Unexpected acceptance/corruption fails even if cleanup
later succeeds.

## Cleanup, bounds and evidence

A fresh twenty-second background finalizer deletes each of the two owned names,
accepts success/NoSuchEntity, proves each absent and verifies the ten-read original
baseline. All four delete/absence stages run even when an earlier stage fails;
original verification is still attempted. Loss, caller cancellation, failed
cleanup or persistent state cannot become a pass. Only the fixed proven-absent
names are deleted, including faulty accepted/lost writes; unknown and original
resources are never repair targets. The outer operator gate still owns process
shutdown and protected fixture removal.

Passing execution makes 182 calls: two snapshots, ten initial reads, two absence
reads, five twelve-call put/eleven-read controls, two eleven-call initial signed
controls, four twelve-call full-capacity signed controls, two twelve-call
remove/absence/ten-read controls and fourteen cleanup/final reads. At most two
probe policies are expected live; five successful puts use two sequential owned
names. No new user, key, role or session is allocated. Existing SDK NoSuchEntity
header-precedence/message-fallback limits and success-envelope guards remain.

The helper strengthens existing omitted-name-second-key-rotation, two-key-limit
and delete-conflict entries. Ordered 161 SDK / 180 combined reports remain
unchanged. Credentials, documents, raw responses and private audit captures remain
in memory; published reports contain boolean metadata.

An independent 182-request oracle constructs all documents, sizes, user/key/policy
inventories and request forms separately, using actual IAM/STS signing and SDK
decoding. It checks exact totals, Latin-1 byte/character differences, key scopes,
all policy text/name/list fields, original/temporary/final user/key/identity
fields, every-request loss, post-ownership cancellation and all six rejected-input
error corruptions. Proven-preexisting names cannot be deleted. Lost committed
writes to either owned name and a faulty accepted quota rejection still fail
after successful deletion. Failed cleanup stages cannot suppress the other name
or final original reads. Preflight covers clients, key inventories, source JSON/
UTF-8/Id and aggregate/model room before transport. Independent synthetic subtests
run in parallel; earlier helper request inventories are unchanged.

```sh
sh tools/go.sh test -race ./internal/probe -run '^TestUserPolicyQuota' -count=1
make check lint test secrets go-quality
python3 tools/run-local-probe.py --roles --diagnostics \
  --server /absolute/reviewed/aervium-dev
```

Ordinary and freshly race-built Core/client local workflows each pass 180/180
against merged Core `9f0cb9c3711dfbb5e97c448ac072f8d6ab3c9ecf`, with exact
ordered case IDs/names matching each other and the preceding trust-replacement
batch. Restoration, audit pairing/redaction, process shutdown and protected fixture
cleanup pass. Foundation and full local Go quality pass, including ordinary/race
scripted regressions, security analysis, bounded existing fuzzing and FreeBSD
amd64/arm64 plus OpenBSD amd64 cross-builds. The focused quota fixture/guards also
pass with race detection. The ordinary probe is restored afterward. The PR records
the exact signed Conformance head and required self-hosted CI.

Role/trust aggregate quota boundaries, local policy-count limits, broader grammar,
session inputs, cursor
interleavings and final traceability remain open. Historical native/fuzz evidence
retains its original source pair; final CLI/native/fuzz/artifact acceptance stays
separate. AWS reference and dedicated AMD64 performance remain deferred. This
batch does not close M1 or claim C1/C2 acceptance.
