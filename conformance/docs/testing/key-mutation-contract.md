# ListAccessKeys cursor mutation walk

Approved scope: IAM-PAGE-001, IAM-KEY-001, IAM-USER-001,
IAM-ATOMIC-001, STS-IDENTITY-001 and M1-QUERY-001 in the approved M1 contract/TDD.
Lists permit acknowledged writes to change subsequent pages, without a snapshot
promise. This bounded developer walk uses public SDK APIs and does not establish
AWS observations, general concurrent atomicity or released C1/C2 equivalence.

## Original preservation and owned fixture

`checkKeyMutationWalk` receives complete independently known bootstrap/probe
users, two Active full probe keys, exact read policy and both probe identities.
Preflight checks all clients, same-account user fields, complete distinct keys,
bootstrap credentials, UTF-8 JSON-object policy and the derived temporary name.
Thirty-two invalid setup modes fail before transport. These are fixture guards,
not new server validation rules.

Two known-name snapshots establish bootstrap-admin text and bootstrap key date.
Ten baseline reads preserve both complete original users, both probe key metadata
records, bootstrap key metadata, exact original/bootstrap policy inventories and
texts, both probe STS identities and source key's complete authorized GetUser.
During the owned walk, the complete temporary user joins the user inventory and
two extra reads require its exact key metadata and empty policy inventory.
Original keys are never disabled/deleted; original users/policies remain untouched.

A GetUser NoSuchEntity proof precedes ownership registration of the single fixed
name formed by appending -keypages to the probe user name. Register cleanup before
CreateUser. Create only that user at /, with two initial keys and one later
replacement. At most two keys coexist on the temporary user. No temporary policy,
role or session is allocated; original permissions are never replaced.

Key IDs are sorted from validated public creation outputs. Only outputs with
complete matching metadata, secret/date/status fields and IDs distinct from
bootstrap/original/all earlier temporary IDs become known cleanup IDs. Returned
inventories never supply deletion IDs. The helper never retries allocation.

## Eight page decisions

1. Create two keys and read the smaller ID at MaxItems 1. Require a truncated
   page and nonempty opaque marker; creation order does not determine key order.
2. Disable the unseen larger ID. The saved marker returns its complete Inactive
   metadata as the final page. Inactive keys remain members of ListAccessKeys.
3. Disable the already emitted smaller key. Reusing the same marker still
   returns the unseen Inactive key, with exact creation fields.
4. Reactivate each key, preserving public state after each update. The same
   marker now returns the larger key as Active.
5. Delete the unseen larger key. The saved marker now yields an empty final page.
6. Create one distinct replacement key. Compare its independently returned ID
   with the saved cursor's emitted ID: a later ID is returned, an earlier ID is
   skipped. No retry forces a random allocation onto either side of the cursor.
7. Delete the emitted smaller key. Its original marker remains usable and has
   the same independently known replacement expectation.
8. Delete the replacement. Reusing the saved marker yields an empty final page.

All pages use the explicit known temporary user and MaxItems 1. Exact metadata,
status/membership, truncation and marker presence/absence must match expectations.
The cursor remains opaque and is forwarded unchanged. Full original/temporary
preservation follows every acknowledged allocation/update/deletion/page group.
Replacement is a new key with a new ID, not reinsertion of a deleted ID.

## Independent bounded cleanup and lost allocations

A fresh twenty-second background context attempts deletion of every validated
allocation ID independently, accepting success or complete NoSuchEntity/404.
It then independently reads empty keys/policies, attempts DeleteUser, proves
GetUser absence, and verifies the original baseline even after earlier cleanup
failure. Already absent user/key/policy reads are valid modeled absence outcomes.
No returned policy name is adopted for removal. Failed assertions remain failed
through cancellation or successful cleanup; baseline reads stop at their first
bad result. The outer process owner verifies teardown and protected fixture removal.

A lost/malformed CreateAccessKey response never supplies an ID to delete. If the
write committed, public empty-key verification and DeleteUser/absence cannot pass;
original inventory verification also detects residue. The case remains failed,
and the independent process teardown removes the unresolved developer fixture.
This does not claim successful public reconciliation of an unknown allocation;
the separate lost-response operator suite covers its declared recovery contract.
A lost user-create response still permits deletion of the one proven-absent owned
name. Preexisting names never become owned or deleted.

Passing execution adds 277 calls: thirteen snapshot/baseline/ownership reads,
nineteen action/preservation groups of thirteen calls (user creation, three key
creations, four updates, three deletions and eight pages), and seventeen final
calls (three known-ID deletes, empty keys/policies, user deletion/absence and ten
original reads). Stable ordered 161 SDK / 180 combined report entries remain
unchanged inside first-key-page; the earlier pagination helper stays unchanged.

`TestKeyMutationWalkSDKSequenceAndCleanup` supplies an independent literal
277-request oracle for both initial creation orders and both replacement positions.
Actual SDK signing/decoding verifies every Action/Version, form, endpoint, caller,
marker, request bound and fresh cleanup context. Faults cover every request loss,
cancellation from ownership onward, committed user/key allocations with lost
responses, malformed/aliased allocation outputs, complete user/key/policy/identity
corruption, collection membership, page markers and independent finalization
failures. Explicit unknown-allocation scripts retain residue/failure and prohibit
adopting its returned inventory ID. Successful-or-absent cleanup deletion is valid;
arbitrary nonempty opaque marker text cannot be judged locally.

## Focused verification and remaining gates

```sh
sh tools/go.sh test ./internal/probe -run '^TestKeyMutationWalk' -count=1
sh tools/go.sh test -race ./internal/probe -run '^TestKeyMutationWalk' -count=1
sh tools/go.sh run-tool staticcheck ./internal/probe
make check lint test secrets
python3 tools/run-local-probe.py --roles --diagnostics \
  --server /absolute/reviewed/aervium-dev
```

Ordinary/race tests, related key pagination/field/error regressions,
affected-package analysis and foundation checks pass. One ordinary SDK/operator
run passes all 180 cases against reviewed Core
`ce4e3918435d71a95add7929a708a74ed37ffb43`; its ordered report inventory matches
the preceding role-policy mutation batch. Public restoration, private audit,
shutdown and protected fixture cleanup checks pass. Required focused self-hosted
CI records its signed head in the PR.
Full/native/extended-fuzz validation remains a deliberate milestone checkpoint;
historical source pairs retain their recorded scope.

Foreign key/user-policy/role-policy cursors, remaining session combinations/
allocation checks, final traceability, CLI and candidate/native/fuzz/artifact
acceptance remain open. AWS reference and dedicated AMD64 performance remain
deferred. No M1 closure or AWS compatibility release claim follows from this batch.
Credentials, documents and raw response/audit values stay out of reports.
