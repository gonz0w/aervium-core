# M2 isolated portable local identity components

Tracks [Core #92](https://github.com/gonz0w/aervium-core/issues/92). Implements
portable comparisons under the [admitted local identity v1 contract](../milestones/M2-bootstrap-control-plane/local-identity-contract-v1.md),
accepted through [Core #91](https://github.com/gonz0w/aervium-core/pull/91), merge
`6b4bfe23ca89a79a1377cf1c8d670a982a3fe8c0`. This is synthetic component evidence,
not an installed account inventory, actual kernel/libc observation or startup
authority. No personal host account files are inspected.

`internal/localidentity` uses the standard library and existing `durableconfig`
package only. `Parse`/`Read` admit complete public passwd/group/NSS text inputs.
They bound each file to 1 MiB, 4,096 physical lines and 16 KiB per line including
LF; `Read` consumes at most the byte cap plus one from each supplied reader and
suppresses diagnostics. Name/numeric/password/member/NSS rules are exact; every
malformed non-comment row rejects. Unrelated UID/GID aliases are allowed, while
selected protected IDs must identify one row. Root/toor is a positive fixture.

`Inventory.Plan` requires a privately validated configuration and enforces the
three private primary groups, exact operator/socket membership, and installed
role group sets. Membership includes all primary users and explicit members;
it is indexed once by GID to avoid repeated account scans. Inventory/plan internals
remain private, the plan retains its own parsed snapshot even after whole-value
assignment to the caller's inventory, input-byte edits cannot change it, and detached expectations
cannot manufacture an admitted plan. Nil/zero objects reject with one fixed
error. Ordinary String/GoString formatting redacts inventories, expectations,
plans and observations.

`CheckWriter`/`CheckMigrator` compare supplied before/after real/effective/saved
UIDs/GIDs, taint and primary-plus-supplementary group sets. Reordering and set
duplication are allowed; missing/extra/out-of-range groups reject. Each supplied
group slice is bounded at 4,096 entries. These functions perform no syscall and
cannot prove that the supplied credentials came from the process.

`CheckObservations` compares two supplied complete libc stdout inventories and
six account plus ten group keyed observations in the admitted fixed order.
It checks all fields, including unrelated rows and public metadata. Row/member
order is irrelevant; duplicates, missing/extra/stale/wrong rows reject. The
helper-only three-field empty-group form is supported without weakening the
four-field text-file grammar. This function does not execute `getent` or validate
exit status, stderr, deadlines, credential provenance or helper custody.

| Test | Requirement / assertion |
| --- | --- |
| `TestInventoryPositive` / `TestSelectedIDBoundaries` | M2-ID-001/002: valid public/NSS grammar, comments/UTF-8 metadata, name/ID bounds and UID/GID namespace overlap, root/toor and unrelated aliases, detached exact expectations |
| `TestPublicRowRejections` / `TestNSSRejections` | M2-ID-001: missing/extra fields, invalid passwords/names/integers, decoded text controls, duplicate/dangling/empty members, remote/compat/cache/custom NSS sources, missing/duplicate mappings and non-ASCII whitespace |
| `TestInventoryBounds` / `TestReadBoundsAndErrors` | M2-ID-001 and supplied-reader subset of M2-ID-004: exact byte/line/count limits, LF/UTF-8/BOM/control rejection, capped reads and fixed errors even after partial input |
| `TestMembershipAndAliasRejections` | M2-ID-002: hidden primary members, protected UID/GID aliases, absent IDs/groups, shared/zero/private mismatch, root/postgres/unrelated operator members, missing socket members and extra installed privileges |
| `TestSuppliedCredentials` | Comparison subset of M2-ID-003: supplied writer/migrator distinction, every real/effective/saved UID/GID mismatch, taint, before/after changes and missing/extra/oversized groups |
| `TestObservationPositive` / `TestObservationRejections` | Byte-comparison subset of M2-ID-003: reordered complete inventories/members, both empty-group forms, all eighteen missing/malformed outputs, each keyed row, unrelated and selected metadata mismatch, zero-exit truncation represented as supplied incomplete bytes |
| `TestNoPartialOrManufacturedPlan` | Invalid/nil objects, no partial result, caller-byte/expectation immutability, whole inventory value replacement and ordinary diagnostic redaction |
| `FuzzInventory` | Bounded arbitrary three-file inputs, fixed/no-partial errors, byte/stream parity, stable expectations and an independent raw-row primary/explicit membership oracle |
| `FuzzObservations` | Arbitrary replacement in each of eighteen fixed output slots, compared with an independent full-row/member normalization oracle and known synthetic fixture |

Focused development runs this package's tests/race/static/security checks and
short fuzz probes. The final security-sensitive candidate runs foundation
verification and `make go-quality`, including all thirteen Core bounded fuzz
targets and BSD cross-builds. This change adds two M2 targets to the
[release inventory](release-fuzz.md): the complete M2 checkpoint now has sixteen
Core/Conformance targets (at least 160 mutation minutes). Historical eleven-entry
M1 receipts remain unchanged and do not qualify these new targets.

## Remaining native and integration gates

The public portable APIs covered here open no file, capture no kernel identity,
invoke no helper, and read no environment. The later
[private helper executor](M2-helper-executor-components.md) has separate synthetic
process evidence and no exported invocation API. They do not alter an OS identity or start a
command/listener. No OS account/group is installed or database role selected.
A parsed inventory and comparison plan are detached expectations;
passing supplied observations does not create a native custody handle. They
cannot authorize a durable read/write or satisfy complete M2-CONFIG-002/OWN-001.

[Isolated native kernel capture](M2-kernel-credential-components.md) now supplies
a detached actual process observation. The remaining native implementation must
compose [retained registry/helper custody](M2-registry-custody-components.md), verify
successful libc observations through the bounded non-root executor, and qualify
selected installed packages, process termination and cleanup. It must retain/
revalidate authority through target admission, locks, DB checks and operation/
service lifetime. Actual peer-role/storage binding, ownership locks, schema/
payloads and operator workflows remain separate open gates. No cross-build
substitutes for FreeBSD execution. AWS and measured AMD64 performance remain
deferred.

Review/merge is the only maintainer task for this component; native fixtures
use disposable VM numeric identities rather than changes to the personal host.

## Observation-plan boundary follow-up

Tracked in [Core #159](https://github.com/gonz0w/aervium-core/issues/159), under
live identity gate #106. The
[owner refinement](../milestones/M2-bootstrap-control-plane/live-identity-owner-v1.md)
was admitted in [Core PR #158](https://github.com/gonz0w/aervium-core/pull/158),
merge `4b704fd4280a39613b04d01288544e796f195a6e`.

`Plan.ObservationQueries` returns fresh slices for the exact eighteen query
argument lists, derived from privately validated rows with canonical decimal
IDs. It performs no lookup, reads no file and grants no execution authority.
`Plan.CheckObservation` exposes the existing single-slot comparator with the
same fixed `ErrIdentity`, nil/zero-plan rejection and 0–17 slot bound. The
complete comparison and private helper now use that same method; no duplicate
parser or policy is introduced. The helper remains private in `localidentity`;
its command, guard, deadline, cap and terminal cleanup behavior is unchanged.

| Test | Observable assertion |
| --- | --- |
| TestObservationQueriesDetached | Exact eighteen query sequence; each result slice is independent; mutation/appending/removal cannot change other slices, subsequent results or retained comparisons |
| TestSingleObservationBindings | All 324 slot/output pairs preserve exact expected row binding, including intentional UID/name equality; malformed inputs reject with fixed errors; caller input stays unchanged |
| TestObservationPlanInvalidInputs | Nil/zero plans yield no partial query arguments; invalid plans and negative/unknown slots cannot admit an observation |
| TestObservationPlanConcurrentCopies | Eight concurrent callers repeatedly mutate detached query results while all held comparisons stay stable; race checks pass |
| FuzzObservations | Existing independent full-row/member oracle plus single-slot/complete comparison parity and unknown-slot rejection; no new target |

Local observation, 2026-10-10, pinned Go 1.27.2 on Darwin/arm64: package race
tests pass, including the existing synthetic helper failure/cap/cancellation/
cleanup cases. Statement coverage is 99.2% for this platform selection and
100% for the three observation comparison/query methods. This is not native
coverage or proof of all runtime failure interleavings. The focused ten-second
fuzz run passes 540,728 executions with four workers, a warmed 83-entry baseline
and two new interesting inputs. Required Go analysis passes, including native
build selections. Foundation checks and full final-head CI are reported in the PR.

No installed-helper or native VM execution was performed for this follow-up.
Earlier receipts, failed attempts and platform/fixture-only skips retain their
own exact candidates and scopes. The [fuzz inventory](release-fuzz.md) remains
fourteen Core plus three Conformance targets; expanded assertions do not enlarge
historical receipt coverage. Required full risk-sensitive CI runs at the final
PR head, with native/client/extended-fuzz qualification batched at a meaningful
runtime checkpoint.

This implements only the approved pure boundary needed before executor
relocation. It adds no exported process runner, custody callback, runtime
entrypoint, OS-account read/change, new dependency or persistent format.
Successful comparisons and returned arguments remain detached metadata.
Executor relocation, actual native lifetime-owner construction/revalidation,
copy/cancellation/close authority, retained config/key, target/lock/database
integration and complete M2-ID-003/004 admission remain open under #106/#107/#105.
AWS reference and measured AMD64 performance stay deferred.
