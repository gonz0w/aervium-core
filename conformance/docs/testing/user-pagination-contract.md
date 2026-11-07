# M1 ListUsers pagination checks

Approved scope: [Core operation contract](https://github.com/gonz0w/aervium-core/blob/a8d8ec02f6576d7ded1bc9e40689e7851cd03ac1/docs/milestones/M1-compatibility-identity/operation-scope.md)
and TDD section 5, IAM-PAGE-001. The existing `filtered-user-list` case now checks
first, next and final pages and a controlled write between pages through the
pinned official IAM SDK, in addition to the original single-result filtered list.
No Core types, serializers or marker keys are imported.

## Workload and assertions

The existing run-prefixed user supplies known fields from creation. Its unique
PathPrefix initially returns exactly that user, false IsTruncated and no Marker.
The probe proves two additional names absent using GetUser before attempting
creation, then creates `-z` followed by `-a`. The `-z` user has a nested child path;
`-a` shares the original path. Creation order differs from expected display-name
order: original, `-a`, `-z`. Bootstrap lies outside the run prefix.

A fixed three-request walk uses MaxItems=1 and forwards each opaque Marker
unchanged. Every page must contain exactly its known user in the expected order,
with UserName, Path, UserId, Arn and CreateDate equal to creation and unsupported
fields absent. The first two pages require true IsTruncated and distinct nonempty
markers; the final page requires false and an absent Marker. Unknown, duplicated,
missing or reordered users cannot pass by matching an ID alone. The probe never
decodes or signs markers and uses no unbounded SDK paginator.

Additional public SDK checks require:

- Omitted MaxItems and accepted MaxItems=1000 return all three known users in order,
  false IsTruncated and no Marker. This checks omission admission on three users,
  not the exact default page capacity of 100.
- An unmatched child PathPrefix returns an empty Users collection, false
  IsTruncated and no Marker.
- Reusing the first cursor with a different PathPrefix, an altered cursor,
  MaxItems=1001 and a ListUsers cursor supplied to ListRoles reject with the
  complete developer ValidationError/HTTP 400 SDK predicate.

All successful calls use the primary [success-envelope transport](query-success-contract.md).
Developer error expectations remain independent of live AWS observations.
The fixed traversal has no writes between requests. A second bounded traversal
checks the developer's live ordered behavior already exercised by the approved
IAM-PAGE-001 Core component test: obtain a fresh one-item first page, delete the
unseen `-a` user and confirm GetUser rejects it, prove the replacement `-m` name
absent, then create it with complete modeled fields and an ID distinct from all
three prior users, including the deleted user. Resume with the original opaque
first-page Marker unchanged. The next page must contain exactly the new `-m`
user, true IsTruncated and a distinct nonempty Marker; the final page contains
exactly `-z`, false IsTruncated and no Marker. A fresh unmarked list must contain
original, `-m`, `-z` with unchanged surviving fields and no deleted user.

This is a sequential, controlled deletion/insertion, not a simultaneous-write
stress test. It rejects deleted snapshot entries, skipped replacements, altered
survivor/replacement fields and broken markers. It does not promise snapshot
pagination, cover deletion of the cursor's returned user or insertion before
that cursor, or establish live AWS mutation semantics. Foreign-account/process
cursors remain covered by the separate isolation and Core component suites.

## Cleanup and reporting

After a pre-create absence check, each attempted name is registered before its
mutation. A malformed or lost successful create response can still represent a
committed allocation, so deferred cleanup deletes every registered name through
public APIs, even after an intermediate assertion fails. It accepts successful
deletion or a complete modeled NoSuchEntity rejection, continues after a failed
deletion, and then re-lists the prefix to prove exact restoration to the original
user. Cleanup/restoration failures fail this existing case. A preexisting name
is not registered or deleted. The temporary users receive no keys or policies.

The normal path has twenty-seven bounded SDK calls and at most four live users
in the clean process (bootstrap, original and two temporary users at a time).
The finalizer also attempts deletion of the already-removed `-a` name and requires
its complete NoSuchEntity rejection. Generated names, IDs, dates and cursors stay
in memory. Existing case IDs/names/order, JSON schema,
180 combined SDK/operator/audit cases and separate operator report inventories
remain unchanged. Performance clients and their workload are unaffected.

## Regression and acceptance limits

`TestUserPageFieldRegressions` rejects corrupted order, membership, fields and
next/final marker states. `TestUserPaginationSDKSequenceAndCleanup` runs actual
pinned SDK serialization/decoding against independent scripted Query responses.
It checks exact Action/Version, names, paths, sizes and cursor forwarding; rejects
wrong second-page users, repeated/missing markers and malformed create responses;
and verifies cleanup on failure, no deletion of a preexisting name, and rejection
of cleanup or restoration failures. Mutation regressions cover a rejected delete,
a deleted user still readable/returned, a preexisting replacement, malformed
replacement creation and reuse of the deleted ID, skipped/corrupt replacements,
repeated/missing next markers, an invalid final page and stale current state.
Each scripted failure case checks the exact bounded requests and public finalizer.
This synthetic transport is a harness regression, not a product or AWS emulator.

```sh
sh tools/go.sh test -race ./internal/probe -run '^TestUser(Page|Pagination)' -count=1
make go-build
python3 tools/run-local-probe.py --roles --diagnostics --server /absolute/reviewed/aervium-dev
```

The local real-Core workload passes with all 180 existing cases, protected fixture
cleanup and private audit checks. This closes the primary probe's fixed-fixture
multi-page ListUsers gap and one controlled mutation scenario, not every
input/default combination, rejected mutation preservation or AWS equivalence. Final reviewed-candidate native/eleven-target
fuzz, CLI/dependency/workflows, bounded separately authorized AWS reference,
normalized differences and release artifact gates remain open. Historical fuzz
and native records retain their exact older sources. Dedicated amd64 performance
remains deferred; M1 and C1/C2 release acceptance remain open.
