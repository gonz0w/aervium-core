# Access-key ID and status boundaries

Approved scope: IAM-KEY-001, IAM-ID-001, STS-IDENTITY-001 and M1-QUERY-001
in the [M1 operation contract](https://github.com/gonz0w/aervium-core/blob/be0ad5326dc224b24007ce1f2c4879dba59177a3/docs/milestones/M1-compatibility-identity/operation-scope.md)
and TDD sections 5 and 7. This follows the required and optional user/key target
batches without expanding the API subset or changing Core behavior.

The pinned [IAM model](https://github.com/aws/api-models-aws/blob/a0767ac42e279dfc8b311564c33436f8abfd3031/models/iam/service/2010-05-08/iam-2010-05-08.json)
records `accessKeyIdType` length 16–128 and the word-character pattern
`^[\w]+$`. The local source SHA-256 was verified against Core's reviewed model
manifest: `c1f74d3eda269e4fa2f00b57d57ed19c0e0a6d7fc7c70d4e351e319d178430f9`.
These requests test modeled input admission, not universal generated key formats.

## Sixteen signed controls

`checkAccessKeyInputBounds` runs after both probe keys are Active and the explicit
deny is removed. For each of UpdateAccessKey and DeleteAccessKey, it supplies the
known probe UserName and one of six independently specified IDs:

| ID input | Developer expectation |
| --- | --- |
| 15 ASCII letters | ValidationError / HTTP 400 |
| 16 ASCII word characters, including underscore | NoSuchEntity / HTTP 404 |
| 128 ASCII letters/digits/underscores | NoSuchEntity / HTTP 404 |
| 129 ASCII letters | ValidationError / HTTP 400 |
| 16 bytes including `!` | ValidationError / HTTP 400 |
| 16 UTF-8 bytes including `é` | ValidationError / HTTP 400 |

The original two IDs are independently validated 20-character creation results,
and the complete initial key inventory contains only those keys. Thus the
well-formed 16/128-character IDs are proven absent before requests. NoSuchEntity
establishes validation admission followed by key lookup, rather than a successful
boundary-key allocation or mutation. It prevents a rejection-only test from
mistaking overly restrictive validation for correct behavior. Update supplies
valid Inactive status on every ID control.

Four more UpdateAccessKey requests use the original first key's valid ID with
Status `active`, `inactive`, `Active ` or `Broken`. Each requires
ValidationError/400 while both original keys stay Active. Exact Active/Inactive
success and their authentication effects remain covered by the existing SDK
lifecycle and role-session explicit-target controls. This batch does not claim
every shared status-enum value or input combination.

All sixteen POSTs authenticate explicitly as bootstrap through the pinned signer,
with IAM Version 2010-05-08, explicit region and guarded transport. Each requires
full IAM error XML: namespace, Sender/code, bounded nonempty message and exact
XML/header request-ID correlation. SDK-local validation cannot substitute for
server execution. Error spellings/order are developer expectations pending the
deferred normalized reference gate.

## Preservation, bounds and independent fixtures

The helper reuses the public snapshot/preservation executor with a separate
request inventory. Known-name bootstrap policy JSON and known-key UTC date
snapshots precede ten initial reads. After every rejection, ten reads preserve
the exact two-user inventory and complete fields, both Active probe keys, single
Active bootstrap key/date, read/bootstrap policy names and exact documents,
authorized omitted-name GetUser and exact identity under both probe credentials.
Complete key lists retain order and require no truncation/marker. No returned
name/ID drives a new walk, write or cleanup target.

An independent twenty-second context repeats all ten reads after ordinary
failure, a lost response or caller cancellation. Verification stops at the first
failed assertion and cannot repair originals or conceal a failed request.
Passing execution adds 198 calls: two snapshots, ten initial reads, sixteen
rejections each followed by ten reads, and ten final reads. It makes no successful
mutation/allocation/deletion and owns no resource. Existing public workflow and
disposable process/fixture cleanup remain mandatory.

It strengthens the existing rotation, two-key-limit and delete-conflict cases,
retaining their original controls, ordered 161 SDK / 180 combined cases and JSON
schema. Required and optional target helpers retain separate 132/242-call bounds.

`TestAccessKeyInputBoundsWireAndPreservation` uses an independent sixteen-request
oracle and synthetic IAM/STS XML through the actual signer and pinned SDK. It
checks exact ID lengths/characters, status/target/action parameters, signing
credentials/scope, versions/endpoints and absence of session tokens. Fixtures
corrupt every initial/final state property and every preservation read after
all sixteen controls, accept invalid inputs, damage code/status/namespace/IDs,
lose each response and cancel each request. Snapshot and live-identity failures
require bounded independent final verification. The original required/optional
fixture inventories still pass. No Core imports, sockets or private state occur.

Local ordinary and race-built Core/client SDK/operator execution each pass
180/180 with unchanged ordered IDs/names versus the optional-target batch on
reviewed Core `be0ad5326dc224b24007ce1f2c4879dba59177a3`. Foundation and full
local Go quality checks, including ordinary/race regressions, bounded existing
fuzz targets and BSD cross-builds, pass; exact required PR CI is recorded separately. Credentials, responses, documents and raw
audit records stay private; reports publish booleans. Other name/path/policy/
session bounds, cursor work, CLI and final-candidate/native/fuzz/artifact gates
remain open. Historical native/fuzz sources retain exact identities. AWS reference
and dedicated AMD64 performance remain deferred. No M1 or C1/C2 closure is claimed.
