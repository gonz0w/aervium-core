# M1 ListRoles pagination checks

Approved scope: [Core operation contract](https://github.com/gonz0w/aervium-core/blob/b999d6be1973948be01b115610456e7bc9a7d692/docs/milestones/M1-compatibility-identity/operation-scope.md)
and TDD section 5, IAM-PAGE-001. The existing `first-role-page` case now includes
an independent, bounded three-page SDK walk. Existing `last-role-page`, wrong
filter, corrupt marker and zero-size cases remain in their original order.

## Workload and assertions

The existing run-prefixed `-other` and `-reader` roles supply complete known
creation fields. A maximum-size filtered list must first return exactly those
two roles in display-name order, false IsTruncated and no Marker. The probe
proves the additional `-z` name absent through GetRole, then attempts creation
under a nested child path with bootstrap-user trust. Description and duration
are omitted; the result must have absent Description, default duration 3600,
complete modeled fields and a RoleId distinct from both original roles.

Creation order is `-reader`, `-other`, `-z`; expected display-name order is
`-other`, `-reader`, `-z`. Three fixed MaxItems=1 calls must return exactly those
known roles in order. Every RoleName, Path, RoleId, Arn, CreateDate, encoded trust,
Description presence/value and MaxSessionDuration must equal creation, with
unsupported boundary/tags/last-used fields absent. The first two pages require
true IsTruncated and distinct nonempty opaque markers. The final page requires
false IsTruncated and absent Marker. Markers are forwarded unchanged; the probe
never decodes/signs them or uses an unbounded SDK paginator.

Additional public SDK checks require:

- Omitted MaxItems and MaxItems=1000 return all three known roles in order with
  false IsTruncated and no Marker. This proves omission admission on three roles,
  not the exact default capacity of 100.
- An unmatched child PathPrefix returns an empty Roles collection with false
  IsTruncated and no Marker.
- Changed-filter and altered-marker requests, MaxItems=1001 and a ListRoles
  marker supplied to ListUsers reject with the complete developer
  ValidationError/HTTP 400 SDK predicate.

All successful primary calls use the independent
[success-envelope transport](query-success-contract.md). These are developer
contract checks, separate from live AWS observations. There are no writes during
the fixed traversal. A second bounded traversal checks one controlled write
between pages: obtain a fresh first-page cursor for `-other`, delete the unseen
`-z` temporary role and require its GetRole absence, prove the `-s` replacement
name absent, then create it under the same nested path. The replacement requests
Description `pagination replacement` and duration 7200; complete creation fields
and an ID distinct from both survivors and the deleted role are required.

Resume the original opaque first-page Marker unchanged. The next page must
contain exactly the original `-reader` with all fields preserved, true
IsTruncated and a distinct nonempty Marker. The final page must contain exactly
`-s` with its complete known fields, false IsTruncated and no Marker. A fresh
maximum-size list must contain `-other`, `-reader`, `-s` in order, with unchanged
surviving fields and no deleted role. Neither original role is deleted/recreated.

This is sequential controlled deletion/insertion, not simultaneous-write stress
or a snapshot guarantee. Deletion of the returned cursor role, insertion before
the cursor, other interleavings and AWS mutation equivalence remain separate.
Foreign-process markers are covered by existing isolation/component suites.

## Cleanup and reporting

Each temporary name is registered after proving absence and before attempting
creation. A lost or malformed response can still represent a committed role.
Deferred public DeleteRole therefore runs for all attempted names in reverse
order even after an intermediate failure,
accepting only successful deletion or the complete modeled NoSuchEntity error,
and continuing after a failed deletion. The finalizer also checks the already
removed `-z` name; normal execution observes its modeled NoSuchEntity error.
The finalizer has its own twenty-second context deadline so canceled caller
contexts cannot prevent cleanup. It then requires a complete maximum-size list
matching the original two roles exactly. Cleanup or restoration failure fails
the existing case. A preexisting name is never registered or deleted.

The passing helper makes twenty-four bounded SDK calls, including deletion and
restoration, and creates two temporary roles sequentially, for at most three live roles at this
point in the clean workflow. It creates no keys, inline policies or sessions.
Generated values remain in memory. Existing case IDs/names/order, report schema,
SDK pins and all 180 combined SDK/diagnostic/audit cases remain unchanged;
performance clients and their workload are unaffected.

## Regression and execution evidence

`TestRolePaginationPageFieldRegressions` rejects corrupted membership/order,
modeled fields and next/final marker states. `TestRolePaginationSDKSequenceAndCleanup`
uses independent scripted Query responses with actual pinned SDK serialization
and decoding. It checks exact Action/Version, names, paths, omitted parameters,
page sizes and unchanged cursor forwarding. Negative scenarios cover initial
inventory mismatch, preexisting names, malformed/lost creation, reused RoleId,
wrong first/next/final roles, repeated/missing/extra markers, incomplete/reordered
all-pages and nonempty unmatched results, invalid rejection statuses, failed
cleanup/restoration and caller cancellation. Every scenario checks the exact
bounded requests and finalizer. Mutation regressions also cover invalid first
pages, failed deletion, a deleted role still readable/returned, preexisting
replacement names, malformed/lost replacement creation, reuse of deleted or
surviving IDs, skipped/corrupt replacements and surviving fields, broken markers,
stale current state and cancellation after replacement creation. This is a
harness regression, not a Core or AWS emulator.

```sh
sh tools/go.sh test -race ./internal/probe -run '^TestRolePagination' -count=1
make check lint test secrets go-quality
python3 tools/run-local-probe.py --roles --diagnostics --server /absolute/reviewed/aervium-dev
```

The local real-Core run passes all 180 cases against maintainer-merged Core
`0137468f4a56f9211c1483d718c1c1aa7547143b`, with protected fixture cleanup and private
audit checks. An independently built Conformance baseline at
`c3e7fc3daa76c39161e11c73f5c2d53b6ce3ee35` also passes; ordered IDs/names, case count
and SDK pins match exactly. These local results do not extend historical native
or fuzz records to the new assertions. Final-candidate native/eleven-target fuzz,
CLI dependency/workflows, normalized reference differences and artifact gates
remain open. AWS reference and dedicated amd64 performance are deferred by the
maintainer, without waiving their acceptance requirements. M1/C1/C2 acceptance
remains open.

The [native role pagination refresh](native-bsd.md#verified-role-pagination-refresh--2026-10-04)
now executes this complete helper and its independent scripted regressions on both
patched BSDs at merged Core `1ff4247b8d06eb053ca4f219c3c38b3093bb6fbc` and
Conformance `a677ede911714f4c3fda63d10e07e38cd91aee30`. All 180 primary cases and
all 788 combined SDK/operator cases pass per OS; exact source/report/inventory
verification passes. The older checkpoint and fuzz records retain their exact
inputs. Final release-candidate execution and deferred gates remain separate.
