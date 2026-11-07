# M1 ListRolePolicies pagination checks

Approved scope: Core's [operation contract](https://github.com/gonz0w/aervium-core/blob/590e0ce046b028293ebb2cc23477b1ff55ac6216/docs/milestones/M1-compatibility-identity/operation-scope.md)
and TDD sections 5/7, IAM-PAGE-001 and IAM-ROLE-001. The existing
`first-role-policy-page` case includes this bounded public SDK helper. Original
`last-role-policy-page` and wrong-target-role-policy-marker cases keep their order.

## Workload

A MaxItems=1000 list must contain exactly the existing read/second policy names,
with false IsTruncated and no Marker. GetRolePolicy must return their known role,
policy names and complete URL-decoded submitted documents. Prove z-pagination
absent, then PutRolePolicy using the unchanged second policy document. This creates
one temporary inline policy on the existing run-specific role and adds no users,
keys, roles or sessions. Its document duplicates an existing allow and grants no
additional permissions. GetRolePolicy must return that exact name/document.

Three fixed MaxItems=1 calls must return read, second and z-pagination in name order.
First/next pages require true IsTruncated and distinct nonempty opaque markers;
the final page requires false IsTruncated and no Marker. The probe forwards
markers unchanged and never decodes/signs them or uses an unbounded SDK paginator.
Omitted MaxItems and MaxItems=1000 must return exactly all three names with final
marker state. This proves omitted-size admission on three policies, not the exact
default capacity of 100.

The first-page marker must reject with the complete developer ValidationError /
HTTP 400 SDK predicate when supplied to the existing second role, altered by
appending an invalid character, or supplied to ListRoles.
MaxItems=0 and 1001 must also reject. The existing isolation suite checks foreign
user/role-list markers; independent-fixture role-policy cursors remain a follow-up.

Remove z-pagination and prove GetRolePolicy absence. Resume the unchanged second-
page cursor (after second); with the only later policy removed, require an empty
final list, false IsTruncated and no Marker. This is one sequential live cursor
scenario; snapshot semantics, other interleavings and AWS equivalence remain
separate. All successful primary responses also pass the existing independent
23-operation success-envelope guard.

## Cleanup and regression evidence

Register the temporary name only after proving absence and before attempting the
write, so failed/lost responses still trigger cleanup. Deferred DeleteRolePolicy
uses its own twenty-second context deadline and accepts only successful deletion
or complete modeled NoSuchEntity. Normal execution observes NoSuchEntity because
the temporary policy has already been removed. Regardless of deletion failure,
verify the original maximum-size name inventory and both original documents;
cleanup/restoration failures fail the existing case. Preexisting names are never
registered or deleted. Neither original policy is deleted or replaced.

The passing helper makes 23 bounded SDK calls, including public finalization,
with at most three inline policies on the role. Report cases/schema/order, SDK
pins and performance clients are unchanged; generated values remain in memory.

TestRolePolicyPaginationPageRegressions rejects wrong membership/order, duplicate/
missing/extra names and incorrect truncation/next/final markers.
TestRolePolicyPaginationSDKSequenceAndCleanup uses independent synthetic Query
fixtures through the actual pinned SDK. It checks every Action/Version, name,
document, omitted size and unchanged cursor. Failures include initial state/text,
preexisting names, failed/lost writes, wrong temporary text/pages, broken markers,
incomplete default/reordered maximum pages, wrong rejection status, failed deletion,
a still-readable deleted policy, nonempty/malformed end pages, failed cleanup,
corrupt restored names/documents and cancellation after the write. Finalization
must use a fresh context and continue verifying both originals after failures.
This fixture is a harness regression, not a Core/AWS emulator.

```sh
sh tools/go.sh test -race ./internal/probe -run '^TestRolePolicyPagination' -count=1
make check lint test secrets go-quality
python3 tools/run-local-probe.py --roles --diagnostics --server /absolute/reviewed/aervium-dev
```

The expanded local run and independently archived/built Conformance baseline
`fe72a956e5e8f8ce20145aad8134d15fd0a71198` both pass the same ordered 180
SDK/diagnostic/private-audit cases against reviewed Core
`590e0ce046b028293ebb2cc23477b1ff55ac6216`, with cleanup, shutdown, fixture removal
and private audit checks. These local results do not extend historical native/fuzz
records to the new helper. Exact final-candidate native/eleven-target fuzz,
reference/CLI/artifact gates and M1/C1/C2 acceptance remain open. AWS reference
and dedicated amd64 performance remain explicitly deferred.

The [policy pagination native refresh](native-bsd.md#verified-policy-pagination-refresh--2026-10-05)
now executes both policy helpers and their independent scripted regressions on
patched FreeBSD/OpenBSD at merged Core `9b5107ae0b720be6ab0f8667676220c711493b22` and
Conformance `39018882f5aeb9f930d7d08d739784d00a42f57c`. All 180 primary
and all 788 separate SDK/operator cases pass per OS. Original policy restoration,
shutdown, fixture removal and private audit checks pass. Older evidence records
retain their exact inputs; intentional final-candidate acceptance remains separate.

The later [role-policy mutation walk](role-policy-mutation-contract.md) reuses
opaque cursors across controlled unseen/emitted deletions and insertions on both
sides of the cursor. Its 252-call plan preserves complete public role/trust/policy,
source user/key and retained-session state and owns two proven-absent temporary
names. This initial helper and historical native/fuzz evidence keep their original
request/source scope. Foreign cursors and key mutation walks remain separate.
