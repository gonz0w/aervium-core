# ListUserPolicies cursor mutation walk

Approved scope: IAM-PAGE-001, IAM-USER-001, IAM-ATOMIC-001,
STS-IDENTITY-001 and M1-QUERY-001 in the approved M1 contract/TDD.
The contract permits concurrent writes to change later pages and does not promise
snapshot pagination. This deterministic developer walk uses acknowledged writes
between reads; it does not claim a general concurrent snapshot guarantee or AWS
reference observations. Core, dependencies, public API behavior and reports stay unchanged.

## Independently known originals and ownership

`checkUserPolicyMutationWalk` receives complete independently known bootstrap/
probe users, the one Active full probe key, bootstrap credentials, configured
account and exact deny/read originals. Preflight checks clients, complete
same-account users/key, distinct names/signers, exact original names, UTF-8 JSON
objects, raw/model limits and aggregate room for both compact temporary documents.
These are fixture restrictions, not new server grammar rules.

Two public snapshots establish only the known bootstrap-admin text and bootstrap
key creation date. Nine baseline reads preserve the complete two-user inventory,
both known key metadata records, exact probe policy names/texts, exact bootstrap
policy name/text and independently known source STS identity. Temporary names add
one exact GetUserPolicy read each to that baseline, in sorted policy order.
Original user/key/trust/policy resources are never written or repaired.

The fixed temporary names m-pagination and z-pagination are each proved absent
through a public SDK GetUserPolicy before cleanup registration or writes. Only
those known names become owned. Both contain a compact PutUserPolicy deny that
adds no permission; originals stay exact. No returned name is adopted for deletion.
At most four probe policies coexist, all within the aggregate character quota.
No user/key/role/session is allocated.

## Seven page decisions across controlled mutations

1. Put middle and tail, then read deny as the first page and middle as the second.
   Each is truncated with a nonempty distinct discovery marker.
2. Delete the unseen tail and verify absence. Reuse the emitted-middle marker:
   read is now final, with no marker.
3. Reinsert the unseen tail. Reuse that same emitted-middle marker: read is now
   truncated and supplies a distinct read marker. This observes live mutation
   rather than reusing a cached snapshot expectation.
4. Delete the already emitted middle and verify absence. Its saved opaque cursor
   remains usable: read is still the next truncated page.
5. Reinsert middle before the saved read cursor. That cursor skips the reinserted
   name and returns only tail as the final page.
6. Delete the unseen tail again and verify absence. Reuse the same read cursor:
   the final page is empty, untruncated and has no marker.

There are seven page requests including the initial first/second pages. Each
uses MaxItems 1 and the same independently known user. Markers remain opaque:
the helper forwards exact returned values without decoding or synthesizing them.
It rejects marker repetition while discovering a new position; repeated reads
at the same position may return the same valid marker. Names/order/membership,
truncation and marker absence/presence must match each independent expectation.
Complete public preservation follows every admitted write/deletion/page group.
SDK ownership/deletion absence checks require decoded NoSuchEntity/404 metadata;
full raw-envelope checks remain separately documented.

## Fresh cleanup and independent fault oracle

Cleanup registers after both absence proofs and before the first put. A fresh
twenty-second background context independently attempts Delete/Get for both
owned names, accepting successful deletion or NoSuchEntity and requiring absence.
Both stages and original baseline verification still run after earlier cleanup
failure. Lost committed puts, failed deletion, cancellation and changed surviving
state retain failure; cleanup success cannot turn a failed assertion into a pass.
Existing workflow/process finalizers still own the complete fixture.

Passing execution adds 190 calls: thirteen snapshot/baseline/ownership reads,
four put/preservation groups (11/12/12/12 calls), three delete/absence/preservation
groups (12 each), seven page/preservation groups (12/12/11/12/11/12/11 calls),
and thirteen cleanup/final reads. Earlier helper inventories stay unchanged.
Ordered 161 SDK / 180 combined report entries stay unchanged inside first-policy-page.

`TestUserPolicyMutationWalkSDKSequenceAndCleanup` supplies literal documents,
complete independently known fields and the 190-request oracle. Actual SDK
signing/decoding checks forms, versions/endpoints, callers, exact opaque marker
forwarding, fresh bounded cleanup and call limits. Parallel faults cover every
request loss/cancellation, lost first/final put responses, preexisting temporary
names, complete user/key/policy/identity corruption, collections/order/markers,
repeated discovery markers, wrong walk members, SDK error metadata and each
independent cleanup/final stage. Twenty-nine setup modes fail before transport.
The scripts accept valid successful-or-absent cleanup outcomes; they do not
pretend that arbitrary opaque marker text is locally verifiable.

## Focused validation and remaining gates

```sh
sh tools/go.sh test ./internal/probe -run '^TestUserPolicyMutationWalk' -count=1
sh tools/go.sh test -race ./internal/probe -run '^TestUserPolicyMutationWalk' -count=1
sh tools/go.sh run-tool staticcheck ./internal/probe
make check lint test secrets
python3 tools/run-local-probe.py --roles --diagnostics \
  --server /absolute/reviewed/aervium-dev
```

New ordinary/race tests, related pagination/policy/error regressions,
affected-package analysis and foundation checks pass. One ordinary SDK/operator
run passes all 180 cases against reviewed Core
`ce4e3918435d71a95add7929a708a74ed37ffb43`; its ordered report inventory matches
the preceding session-input batch. Public restoration, private audit, shutdown
and protected fixture cleanup checks pass. Required focused self-hosted CI
records its signed head in the PR.
Full/native/extended-fuzz checks remain deliberate milestone gates; historical
source pairs retain their recorded scope.

Foreign key/user-policy/role-policy cursors, key and role-policy mutation walks,
remaining session combinations/allocation and final traceability remain open.
Final CLI/native/fuzz/artifact acceptance is separate. AWS reference and dedicated
AMD64 performance remain deferred. This does not close M1 or establish C1/C2
equivalence. Reports contain booleans; credentials, documents, raw responses and
private audit remain in memory.
