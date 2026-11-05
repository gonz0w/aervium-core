# ListRolePolicies cursor mutation walk

Approved scope: IAM-PAGE-001, IAM-ROLE-001, IAM-ATOMIC-001,
STS-IDENTITY-001 and M1-QUERY-001 in the approved M1 contract/TDD.
Pagination permits writes to change later pages. This deterministic developer
walk uses acknowledged writes between reads; general concurrent snapshot and AWS
reference observations remain separate. Core, dependencies and reports stay unchanged.

## Known originals and bounded ownership

`checkRolePolicyMutationWalk` receives complete independently known source user/key,
peer/reader roles, exact read/second originals and retained session name/clients.
Preflight requires all clients, complete same-account fields, distinct role names,
valid encoded trust/duration, Active full source key, exact original names and
UTF-8 JSON objects within raw/model/aggregate limits. These fixture restrictions
are not server grammar rules. Thirty-six invalid setup modes fail before transport.

Thirteen baseline reads preserve the complete two-role inventory and individual
role fields/trust, exact reader policy names/documents, empty peer policies,
retained session's complete authorized GetRole and STS identity, complete source
user/key metadata, empty source policies and source STS identity. Each owned
policy adds one exact GetRolePolicy read to that baseline in sorted name order.
Original roles, users, keys, trust and policy resources are never written or repaired.

Fixed names s-pagination and z-pagination are each proved absent through public
GetRolePolicy before cleanup registration or any write. Only those names become
owned. Both contain the literal compact Deny iam:PutRolePolicy document, adding
no permission and preserving retained-session GetRole. At most four reader
policies coexist, within the 10,240-character aggregate quota. No user/key/role/
session is allocated; nothing is selected for cleanup from response inventories.

## Seven page decisions across acknowledged mutations

1. Put middle and tail. First page returns read; second returns s-pagination.
   Both are truncated with nonempty distinct opaque discovery markers.
2. Delete unseen tail and verify absence. Reuse the emitted-middle marker:
   second is now final with no marker.
3. Reinsert unseen tail. Reuse that same emitted-middle marker: second is now
   truncated and supplies a new second-policy marker.
4. Delete already emitted middle and verify absence. Its saved cursor remains
   usable: second is still the next truncated page.
5. Reinsert middle before the saved second-policy cursor. That cursor skips the
   reinserted name and returns only tail as the final page.
6. Delete unseen tail again and verify absence. Reuse the same second-policy
   cursor: the final page is empty, untruncated and has no marker.

Seven explicit-target MaxItems 1 pages include the initial first/second pages.
Markers are forwarded exactly and remain opaque, without decoding/synthesis.
Repetition while discovering a new position fails; a repeated read at the same
position may return the same marker. Exact names/order/membership, truncation and
marker presence/absence must match independent expectations. Full baseline
preservation follows every admitted write/deletion/page group. SDK absence checks
require complete decoded NoSuchEntity/404 metadata; raw-envelope checks stay separate.

## Fresh finalization and independent oracle

Cleanup registers after both absence proofs, before the first attempted put.
A fresh twenty-second background context independently attempts Delete/Get for
both owned names, accepts successful-or-absent deletion, and requires each name
absent. Both stages and original baseline verification run after earlier cleanup
failure. Lost committed puts, caller cancellation and changed surviving state
remain failures; successful cleanup cannot erase them. Baseline verification
stops at its first bad public read. Outer role/process finalizers own full teardown.

Passing execution adds 252 calls: fifteen baseline/ownership reads, four put/
preservation groups (15/16/16/16), three delete/absence/preservation groups (16 each),
seven page/preservation groups (16/16/15/16/15/16/15), and seventeen cleanup/final
reads. Earlier helper inventories and ordered 161 SDK / 180 combined report
entries stay unchanged inside first-role-policy-page.

`TestRolePolicyMutationWalkSDKSequenceAndCleanup` uses literal documents,
independently known complete fields and a 252-request oracle. Actual SDK signing/
decoding checks exact Action/Version/endpoint/forms, distinct bootstrap/source/
retained callers, session token placement, opaque marker forwarding, fresh bounded
cleanup and call limits. Parallel faults cover every request loss, cancellation
from the first owned write onward, lost first/final committed puts, preexisting
names, role/trust/source/key/policy/identity corruption, collections/order/markers,
repeated discovery positions, absent next markers, wrong walk members, error
metadata and all independent cleanup/final stages. Successful deletion and
NoSuchEntity are both valid cleanup outcomes; arbitrary opaque marker text cannot
be judged locally. This oracle does not use server internals or synthesize markers.

## Focused validation and remaining gates

```sh
sh tools/go.sh test ./internal/probe -run '^TestRolePolicyMutationWalk' -count=1
sh tools/go.sh test -race ./internal/probe -run '^TestRolePolicyMutationWalk' -count=1
sh tools/go.sh run-tool staticcheck ./internal/probe
make check lint test secrets
python3 tools/run-local-probe.py --roles --diagnostics \
  --server /absolute/reviewed/aervium-dev
```

New ordinary/race tests, related role pagination/policy/error regressions,
affected-package analysis and foundation checks pass. One ordinary SDK/operator
run passes all 180 cases against reviewed Core
`ce4e3918435d71a95add7929a708a74ed37ffb43`; its ordered report inventory matches
the preceding user-policy mutation batch. Public restoration, private audit,
shutdown and protected fixture cleanup checks pass. Required focused self-hosted
CI records its signed head in the PR.
Full/native/extended-fuzz checks remain deliberate milestone gates; historical
source pairs retain their recorded scope.

Foreign key/user-policy/role-policy cursors, key mutation walks, remaining session
combinations/allocation and final traceability remain open. Final CLI/native/fuzz/
artifact acceptance is separate. AWS reference and dedicated AMD64 performance
remain deferred. This does not close M1 or establish C1/C2 equivalence. Reports
contain booleans; credentials, documents, responses and private audit stay in memory.
