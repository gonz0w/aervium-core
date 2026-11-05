# ListAccessKeys pagination and empty results

Approved scope: IAM-PAGE-001, IAM-KEY-001 and M1-QUERY-001 in Core's
[M1 operation contract](https://github.com/gonz0w/aervium-core/blob/be0ad5326dc224b24007ce1f2c4879dba59177a3/docs/milestones/M1-compatibility-identity/operation-scope.md).
This change addresses the first concrete gap in the
[supported-input audit](M1-input-coverage-audit-2026-10-05.md).

`checkKeyPagination` uses only public pinned IAM SDK clients and the workflow's
two existing Active keys. Sort expectations by independently returned key IDs;
require complete UserName, AccessKeyId, Status and CreateDate values. The helper
makes exactly 13 calls on a passing path:

| Calls | Request / required result |
| --- | --- |
| 1–2 | Explicit target/MaxItems 1 first page, then authenticated user with omitted target/MaxItems 1 and exact returned marker; known first/last metadata, truncated first/nonblank marker and final/no marker |
| 3–6 | Default and MaxItems 1,000 with explicit and omitted target; both known keys in order with complete metadata, no truncation/marker |
| 7–11 | Same marker with bootstrap target; altered marker; corrupt marker; MaxItems 0; MaxItems 1,001; each must decode ValidationError/400 with the shared SDK error guard |
| 12 | Key marker supplied to ListUserPolicies for the same target must decode ValidationError/400 |
| 13 | Full explicit-target read must preserve both original keys and complete metadata after all rejected requests |

The existing `first-key-page` records the conjunction of its original assertion
and this helper. The existing `last-key-page` still runs independently with its
original explicit-target/default-size request. No case is added or renamed.

`checkEmptyKeys` makes two explicit-target reads (default and maximum size),
requiring an empty collection, IsTruncated false and absent Marker. It is used
before initial key creation and after deleting the last rotation key, in the
existing `create-user-key` and `rotation-key-cleanup` cases. A failed empty check
marks that case false; it cannot be hidden by successful creation/deletion.

The passing workflow adds 17 reads/rejected reads, no allocations or mutations.
All expectations and credentials stay in memory. Reports publish only existing
stable case IDs/names/booleans; the combined inventory remains 180. Raw key-list
secret non-disclosure, process shutdown, protected fixture removal and private
audit checks remain mandatory and separate.

`TestKeyPaginationSDKSequence` supplies independent synthetic Query responses to
the official SDK. It requires exact user/size/cursor omission and forwarding,
verifies the correct Authorization signer for omitted UserName, and enforces the
bounded request sequence. Corrupt first/next/final/default/maximum/post-rejection
pages and wrong negative codes/statuses fail. Metadata, order, duplicates, missing
next markers, unexpected final markers and transport/cancellation failures are
covered. Missing/duplicate/unsorted expectations reject before any request.
`TestEmptyKeySDKPages` covers both valid empty reads and corrupt/error responses
at each relevant page size. Existing field predicates have independent
per-field corruption regressions in `fields_test.go`/`mutation_state_test.go`.

```sh
sh tools/go.sh test -race ./internal/probe \
  -run 'Test(KeyPaginationSDKSequence|EmptyKeySDKPages)$' -count=1
make go-build
python3 tools/run-local-probe.py --roles --diagnostics \
  --server /absolute/reviewed/aervium-dev
```

Local validation against Core `be0ad5326dc224b24007ce1f2c4879dba59177a3`
passes all 180 SDK/operator/private-audit cases with both ordinary and race-built
Core/client binaries. Ordered case inventories match; public cleanup, process
shutdown and protected fixture removal pass. Complete foundation and Go quality
checks (including bounded fuzzing and BSD cross-builds) also pass. These checks
are local developer coverage; new exact-candidate native and final release
runs remain pending. A two-key quota allows first/final pages, not three populated
pages. Default omission with a small fixture does not prove the numeric default
100 at a large collection (that cannot be created for a two-key user). Foreign
key cursors, inactive-key paging and key mutation between pages remain identified
follow-ups. AWS reference observations, CLI distribution/workflows, dedicated
performance and final-candidate native/fuzz gates remain separate.

The later [key mutation walk](key-mutation-contract.md) adds inactive-key paging,
unseen/emitted deletion and replacement on either side of a saved opaque cursor.
It owns one proven-absent temporary user and preserves all original public state.
The 277-call plan and independent order/position/failure oracles leave this initial
helper and historical native/fuzz source pairs unchanged. Foreign key cursors
and final/reference acceptance remain separate.
