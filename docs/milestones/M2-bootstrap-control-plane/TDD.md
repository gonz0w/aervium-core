# TDD — M2 durable identity and bootstrap

Status: Approved, 2026-10-10. [PRD](PRD.md), [EDD](EDD.md),
[review/admission gate](README.md), [research](../../program/M2-durable-identity-research.md).
These are approved stable test IDs; no test below is claimed implemented/passed.

Approved by maintainer merge of [Core PR #72](https://github.com/gonz0w/aervium-core/pull/72), 2026-10-10, revision `403b93d408699615ad6d2064ff3969324b7b2a6f`.

## Objectives, references and test ownership

Prove durable identity without weakening the existing signing, validation,
authorization, isolation, one-time-disclosure and cleanup contracts. Core owns
unit/component/operator tests; Conformance independently exercises the public
API and lifecycle reports without importing Core internals.

Reuse M1's exact pinned operation/field contract and current reviewed Go SDK
locks. The selected historical qualification used Go 1.27.2, CLI 2.37.7,
FreeBSD 15.1-RELEASE-p4 and OpenBSD 7.9 with 34 applied syspatches. These describe
old evidence, not the future M2 deployment. Capture the current OS patch and
dependency receipt for every new run. PostgreSQL 18.6/pgx v5.11.0 are research
candidates until full module/package admission. No model/client update or AWS
reference observation is part of this package.

CLI use retains its reviewed isolated-VM dependency exception; do not install
the CLI on the host or present its unresolved urllib3/vendor issues as fixed.
Terraform and live AWS remain out of scope. The local QEMU profile is four
vCPUs/4096 MiB; emulation cannot qualify dedicated AMD64 performance.

## Requirement-to-test traceability

T1/T2 are unit/component, T3 native, T4 public conformance, T5 operator workflows,
T7 failure/recovery, T8 migration/rollback and T9 budget observations.

| PRD requirement | Required tests | Level / acceptance gate |
| --- | --- | --- |
| PRD-M2-ID-001 | M2-BOOT-001, M2-BOOT-002 | T2/T3/T5; provision/no implicit import |
| PRD-M2-ID-002 | M2-STATE-001, M2-STATE-002, M2-TIME-001 | T2/T3/T4; retained state/session/trust |
| PRD-M2-ID-003 | M2-KEY-001, M2-KEY-002, M2-KEY-003 | T1/T2/T3/T7; envelope/custody failures |
| PRD-M2-ID-004 | M2-AUTH-001, M2-AUTH-002, M2-AUTH-003 | T2/T3/T4; controlled concurrent authority |
| PRD-M2-ID-005 | M2-AUDIT-001, M2-AUDIT-002 | T2/T3/T7; atomic admission/export capacity |
| PRD-M2-ID-006 | M2-CRASH-001, M2-CRASH-002 | T2/T3/T4/T7; definite/unknown outcomes |
| PRD-M2-ID-007 | M2-BACKUP-001, M2-RESTORE-001 | T3/T5/T7; backup isolation/rejection |
| PRD-M2-ID-008 | M2-RESTORE-002 | T3/T4/T5; old authority and trust invalidated |
| PRD-M2-ID-009 | M2-ROTATE-001, M2-ROTATE-002 | T2/T3/T5/T7; interrupted rotation/retained keys |
| PRD-M2-ID-010 | M2-UPGRADE-001, M2-UPGRADE-002 | T2/T3/T8; compatibility/rollback rejection |
| PRD-M2-ID-011 | M2-OPS-001, M2-OPS-002 | T2/T3/T5/T7; outage/deadline/redaction |
| PRD-M2-ID-012 | M2-COMPAT-001, M2-BUDGET-001 | T2/T3/T4/T5/T9; mode separation/evidence |

## Named scenarios

- **M2-BOOT-001:** empty explicit targets provision once; bootstrap/profile,
  key file and database identity agree. Refuse existing/mismatched state.
- **M2-BOOT-002:** fail at file create/fsync/rename, DB commit and profile delivery.
  No overwrite, implicit rebootstrap/import or false rollback assertion; recover
  an undelivered credential by explicit revocation/replacement within key quota.
- **M2-STATE-001:** exercise all retained object fields/policy text/key status,
  stable IDs and immutable trust bindings before and after SIGTERM/SIGKILL.
  Old authorized keys retain meaning; deleted/recreated identities stay distinct.
- **M2-STATE-002:** restart with live and expired sessions; retain the original
  expiry/token binding and role-policy behavior, endpoint CA and valid cursor
  authentication. Role deletion/recreation cannot restore old session authority.
- **M2-TIME-001:** injected clock regression before admission and during operation
  fails closed against the watermark; expired sessions never gain fresh lifetime.
- **M2-KEY-001:** round-trip envelopes for each secret type; reject tampering,
  wrong key/account/environment/record/purpose/version and truncated data.
  Database dump/WAL/log scans find no known fixture signing/TLS/wrapping secrets.
- **M2-KEY-002:** reject wrong owner/mode, group access, symlink/special file,
  unsafe parent, duplicate IDs/material, oversized/unsupported key files and
  descriptor-substitution races. No listener or replacement state on failure.
- **M2-KEY-003:** exhaust the encryption reservation counter; inject reservation
  commit ambiguity, entropy/sealing failure, rollback and crash. Never encrypt
  without confirmed capacity; count failed attempts and enforce key limits.
  The [v1 format candidate](key-envelope-format-v1.md) maps exact grammar,
  descriptor, context and reservation boundaries. Its
  [synthetic vectors](key-envelope-vectors-v1.json) establish byte/AEAD evidence
  only; M2-KEY-001/002/003 remain open. Use isolated failure processes for fatal
  entropy paths without replacing the production random-nonce generator.
- **M2-AUTH-001:** pause after ingress verification, revoke/delete/recreate its
  key/user, then admit; stale generation/status/ID cannot authorize a mutation.
- **M2-AUTH-002:** serialize simultaneous allow/deny policy/trust changes and
  role deletion with user/session requests. Assert the documented transaction
  order, not a wall-clock guess; all accepted outcomes match that order.
- **M2-AUTH-003:** race capped key/session/entity allocations and duplicates;
  quotas/conflicts remain exact, with no uncommitted credential disclosure or
  hidden identity allocation. Read/GetCallerIdentity authority uses the same gate.
- **M2-AUDIT-001:** fail before state/audit insert and during commit; either
  both are committed or neither is. Inspect separate read/rejection/mutation
  terminal records and preserved attempt/result phases. No secret fields.
- **M2-AUDIT-002:** fail exporter write/fsync/checkpoint; stable IDs permit
  duplicates, no admitted event disappears, exact count/byte backlog admission
  stops at cap and recovers after export. One bounded queue, no hidden drops.
- **M2-CRASH-001:** kill writer/database at controlled transaction barriers;
  verify committed state recovery and rejected-state preservation with safe
  effective flush settings. Label process-crash evidence accurately.
- **M2-CRASH-002:** sever commit acknowledgement for key/session allocation;
  report unknown outcome without retry or plaintext disclosure. Independent
  public metadata/revocation cleanup resolves orphans, including lost responses.
- **M2-BACKUP-001:** stopped-writer backup is consistent and checksummed, includes
  exact environment/schema/key-ID provenance and excludes key file/profiles.
  Wrong paths/ownership/cancellation preserve existing targets and cleanup.
- **M2-RESTORE-001:** isolated restore rejects wrong keys, environment, format,
  corrupt/unauthenticated dump manifest and missing provenance without changing
  the live target. Substituting both dump and its checksum cannot pass the MAC.
- **M2-RESTORE-002:** restore a backup predating revocation; old keys, sessions,
  CA trust and cursors fail before listeners resume. New wrapping key and one
  fresh bootstrap key work, preserved IDs/policies are exact, and a full two-key
  bootstrap fixture still obeys quota after reset. No old authority resurrection.
- **M2-ROTATE-001:** rotate with all secret types and both retained keys;
  injected file/DB commit failures and SIGKILL leave a decryptable all-old or
  all-new committed set. Old backups still decrypt with retained old keys.
- **M2-ROTATE-002:** absent/wrong/exhausted key versions, retained-key limit and
  uncertain commit reject safely. No automatic old-key deletion or blind replay.
- **M2-UPGRADE-001:** compatible exact-revision migration preserves identity,
  encrypted secret bindings and audit; failed migration retains a checked backup.
- **M2-UPGRADE-002:** old binary/unknown schema or envelope reject before bind;
  incompatible rollback uses explicit restore/reset, without down-migration guess.
- **M2-OPS-001:** DB outage/recovery, second writer, pool exhaustion, audit cap,
  malformed connection configuration and cancellation obey connection/deadline
  bounds; inherited PG environment, home/service/password-file discovery,
  unexpected network dial/fallback and peer mismatch are rejected under the
  reviewed construction contract. Readiness tracks actual admission and no
  empty store is synthesized.
- **M2-OPS-002:** profile/key/audit/output scans cover successful and failing
  paths, command arguments/environment boundaries and private artifact cleanup.
- **M2-COMPAT-001:** existing 23-operation wire/field/negative cases pass through
  the durable runtime; unchanged ephemeral developer suites still reset. Keep
  durable lifecycle/audit inventories separate from historical 180/788 reports.
- **M2-BUDGET-001:** capped fixture records Core/DB RSS, disk/backlog growth,
  32-client workload, startup/backup/restore/rotation durations, errors and
  provenance. Preserve/report budget misses; no native-performance acceptance.

## Fixtures, fault injection and evidence

The [typed payload v1 candidate](secret-payload-format-v1.md) adds planned
**M2-PAYLOAD-001** (isolated canonical frame/type/signing conversion and redacted
failure tests) and **M2-PAYLOAD-002** (locked row/envelope/certificate/time
binding, retained restart, rotation/restore, reservation faults and plaintext
exclusion). They refine M2-KEY-001/003, M2-STATE-002, M2-RESTORE-002,
M2-ROTATE-001, M2-UPGRADE-002 and M2-OPS-002. Its
[synthetic proposal vectors](secret-payload-vectors-v1.json) check byte/type
consistency only; neither planned ID nor its broader acceptance gates is
completed by that proposal probe. Maintainer merge admits the codec design, with native,
certificate-lifecycle, database/reservation and independent public qualification
remaining separate before product use.
The design was admitted by maintainer merge of
[Core #152](https://github.com/gonz0w/aervium-core/pull/152), revision
`4498e0097323146127dda657b8a7c551fa707114`. The
[isolated typed reader](../../testing/M2-typed-payload-reader.md) implements the
read-only portion of M2-PAYLOAD-001 with authenticated malformed-payload and
purpose/type/key regressions. The
[isolated encoders](../../testing/M2-typed-payload-encoder.md) add canonical
input conversion, independent golden-frame checks and authenticated round trips
for the writing side of M2-PAYLOAD-001. These portable byte components do not
complete the M2-PAYLOAD-002 integration requirements or native/release gates.

Use disposable dedicated service/database users and distinct owned targets;
never inspect a personal database or reuse a production key/profile. Fault
barriers surround descriptor admission, capacity reservation, authorization,
state/audit writes, commit and response/export delivery. Scripted DB mocks
alone cannot establish PostgreSQL transaction/peer/flush behavior.

Reports contain fixed test IDs/counts, exit categories, exact source/module/tool/
OS/package/options/format hashes and non-secret fixture inventories. Raw SQL,
requests, assertions containing secrets, keys, profiles, dumps and host paths
remain private. Verify expected compiled/named inventory and every fixture's
cleanup. Preserve failed attempts; a retry cannot overwrite their provenance.
No report success before all child processes, listeners and private fixtures
are removed and earlier candidate checkouts remain unchanged.

## Verification cost and final gate

The [isolated v1 byte-component coverage](../../testing/M2-secret-format-components.md)
maps the admitted formats to implemented regression tests and two new bounded
fuzz targets. It covers only byte parsing/encoding and authenticated opening;
M2-KEY-001/002 native/runtime exclusions and all M2-KEY-003 reservation gates
remain open. Format admission is recorded in the [review gate](README.md),
separately from the original vector receipt's historical candidate status.

The [read-only native custody component](../../testing/M2-key-custody-components.md)
adds descriptor, metadata, ACL, owner/mode, substitution and cleanup coverage.
Its privileged tests require an explicit disposable lab; ordinary platform skips
are not acceptance. Target separation, locked startup and file creation/rotation
flush barriers remain separate requirements before M2-KEY-002 can close.

The [admitted configuration/target v1 contract](config-target-contract-v1.md) refines
M2-OPS-001/002 and related custody/recovery gates with planned M2-CONFIG-001/002,
M2-TARGET-001/002 and M2-OWN-001/002 cases. They cover bounded grammar/config
custody, real OS identities, descriptor/ancestry separation, private PGDATA
metadata checks, stable lock contention and session-guard connection accounting.
The [portable configuration component](../../testing/M2-config-components.md)
implements byte grammar and supplied PG-environment rejection under M2-CONFIG-001,
and lexical separation under M2-TARGET-001. Native portions of those IDs and
M2-TARGET-002 and M2-OWN-001/002 remain open. The
[read-only configuration custody component](../../testing/M2-control-custody-components.md)
adds inspected config read/change barriers under M2-CONFIG-002; installed
identity/group and lifetime custody integration remain open. These component
tests do not qualify skipped native checks or an actual cluster/storage binding.

The [admitted local identity/group contract](local-identity-contract-v1.md) adds
planned M2-ID-001/002/003/004 coverage for bounded complete public inventories,
primary/supplementary membership, actual kernel/libc agreement and helper/source
custody, cancellation and teardown. The
[isolated portable components](../../testing/M2-local-identity-components.md)
cover inventory grammar/policy and supplied credentials/stdout comparisons.
[Isolated native kernel capture](../../testing/M2-kernel-credential-components.md)
adds a subset of M2-ID-003 with actual numeric process credentials. Installed evidence is distinct from
helper/source integration and full lifetime authority, which remain open. [Retained registry/helper source custody](../../testing/M2-registry-custody-components.md)
adds isolated descriptors, metadata/ACL/FS/edge checks and invalidation/close
coverage under a subset of M2-ID-004. The [source cleanup correction](../../testing/M2-source-terminal-cleanup.md)
adds sticky close-failure, unpublished-construction classification, copied/concurrent
close and FD-reuse regressions at its own candidate; this remains a prerequisite
to the full private owner. The [private helper executor](../../testing/M2-helper-executor-components.md)
adds synthetic process, cap/deadline, kill/reap/pipe and terminal-shutdown evidence
under M2-ID-003/004 and M2-OPS-001/002 subsets. The [custody-side relocation](../../testing/M2-custody-helper-relocation.md) retains
these component tests and refreshes numeric-role/installed-helper evidence at its
own candidate, including the corrected nonzero inherited-pipe fixture. These
components do not qualify full admission. Synthetic executor fixtures are not installed identity/libc evidence.
The [installed helper checkpoint](../../testing/M2-installed-helper-qualification.md)
separately exercises actual getent/libc agreement, stale/incomplete zero-exit
enumeration rejection and root/NSS rejection in a disposable patched VM. These
M2-ID-003 subsets still do not establish live source/identity authority.
The [admitted private lifetime-owner refinement](live-identity-owner-v1.md)
maps owner admission, copy/concurrency, substitution, cancellation, sticky
cleanup and close-failure cases to M2-ID-001/002/003/004 and M2-OPS-001/002.
It keeps isolated native identity evidence distinct from #107 live config/key
and later target/lock/database/runtime acceptance. Remaining owner lifecycle
and native cases are planned tests. The
[private scheduling component](../../testing/M2-private-identity-lifetime.md)
adds host copy/overlap/cancel/close/hook synchronization and real synthetic child
cleanup-order tests under scoped M2-ID-004 / M2-OPS-001/002. Those host fixtures do not qualify native identity. The
[isolated native composition](../../testing/M2-private-native-identity-owner.md)
adds actual writer/migrator source/kernel/installed-helper admission, retained
revalidation, selected terminal cases and strong root retention. Complete native
substitution/credential/concurrency acceptance remains under #106; held config/key
and runtime shutdown integration remain separate. No native qualification
follows from design approval or host scheduling evidence. The
[native cancellation matrix](../../testing/M2-native-owner-cancellation.md)
adds both-role admission/retained barrier, idle and expired-input cases, with
exact preceding child counts, source-FD release and hook completion checks.
Active-child/deadline/concurrent completion and other native faults remain open.
The [native source-edge matrix](../../testing/M2-native-owner-source-edges.md)
adds actual byte-identical path/inode replacements for all five retained sources
at construction and every admission/retained guard, with cleanup before restoration
and no terminal repair afterward. Other source/credential/concurrency faults stay open.
The
[observation-plan follow-up](../../testing/M2-local-identity-components.md#observation-plan-boundary-follow-up)
implements only detached fixed query arguments and single-slot comparison with
mutation/concurrency/binding regressions and existing-oracle fuzz parity.

Design-only documentation changes run foundation/lint/secret checks. Product persistence,
crypto, identity, modules and shared transport retain full risk-sensitive CI.
During development run relevant component/fault cases plus one public/operator
integration scenario; do not repeat a full local run already passing on that
same PR head without a new failure/risk. Batch native/client/extended-fuzz work
at the complete first-slice checkpoint, updating fuzz inventory through review
when new persistent-format parsers become actual code.

Accept C0 first-slice evidence only after all named applicable scenarios pass
on exact reviewed Core/Conformance/dependency sources, complete native FreeBSD
database/runtime tests, preserved OpenBSD developer compatibility checks,
independent SDK workflows and private artifact/redaction/teardown review.
OpenBSD durable DB deployment is not claimed by a cross-build. No M2 HA/job/
agent or broad milestone-completion claim follows from this slice.

No live AWS reference run, credential setup or AWS-specific harness work is
authorized. Dedicated AMD64 performance remains deferred. M1 release/C1/C2
gates and personal testing remain open unless separately evidenced and reviewed.

The [native source metadata matrix](../../testing/M2-native-owner-source-metadata.md)
adds actual in-place UID/GID/mode faults for all five sources at source acquisition
and every admission/retained guard, with unchanged inode/bytes, cleanup before
restoration and no terminal repair. Other native fault/concurrency gates stay open.

The [native source content matrix](../../testing/M2-native-owner-source-content.md)
adds same-inode/same-size final-byte faults for all five sources at those barriers,
with unchanged UID/GID/mode, confirmed cleanup before byte restoration and no
terminal repair. Writes change mtime/ctime; independent predicate and exhaustive
content coverage, other native faults and concurrency gates remain open.

The [native ancestor metadata matrix](../../testing/M2-native-owner-ancestor-metadata.md)
adds UID/GID/mode faults on all four distinct held directories at those barriers,
with unchanged ancestor inodes and leaf inodes/bytes/size/ownership/mode, confirmed
cleanup before restoration and no terminal repair. Other ancestor edge, ACL/FS,
construction, credential/helper and native concurrency gates remain open.

The [native credential matrix](../../testing/M2-native-owner-credentials.md),
tracked in [Core #179](https://github.com/gonz0w/aervium-core/issues/179), adds
actual both-role initial UID/GID/group/root/taint rejection before helpers and
confirmed source/lifetime cleanup. Runtime triplet faults also set taint; no
independent predicate claim or closure of full #106/#107/#105 acceptance.

The [zero-exit observation matrix](../../testing/M2-native-owner-observations.md),
tracked in [Core #181](https://github.com/gonz0w/aervium-core/issues/181), adds
M2-ID-003 stale/truncated rejection at every slot through successful synthetic
wrappers, with actual native capture/sources/installed baseline lookups and
M2-ID-004 / M2-OPS-001/002 cleanup. No installed getent misbehavior claim or
closure of full #106/#107/#105 acceptance.

The [native helper execution matrix](../../testing/M2-native-owner-execution.md), tracked in
[Core #183](https://github.com/gonz0w/aervium-core/issues/183), adds failed start,
nonzero exit, SIGKILL, stderr and both output-cap failures at every slot for both
roles. Actual native owner custody, installed prefixes and confirmed terminal
cleanup qualify this bounded outcome; uncertain process/reader/pipe cleanup and
active-child/deadline/concurrency completion acceptance remain open.

The [native Wait/pipe uncertainty matrix](../../testing/M2-native-owner-wait-pipes.md), tracked in
[Core #185](https://github.com/gonz0w/aervium-core/issues/185), adds missing Wait
state and zero/nonzero-exit inherited pipes at every slot for both roles.
Shutdown errors, terminal copies, zero source-release calls and held FD identities
persist after fixture process absence and discarded-owner GC until worker exit.
Other process/reader faults and active-child/deadline/concurrency/runtime acceptance
remain open; this does not close full #106/#107/#105.

The [active-child cancellation/deadline matrix](../../testing/M2-native-owner-active-child.md),
tracked in [Core #187](https://github.com/gonz0w/aervium-core/issues/187), adds every-slot both-role
running-child kill/reap and source-release ordering under M2-ID-004 / M2-OPS-001/002. Concurrency
and unconfirmed termination remain open.

The [native release/FD-reuse matrix](../../testing/M2-native-owner-release.md)
qualifies M2-ID-004 / M2-KEY-002 / M2-OPS-001/002 subsets through real native owner
close failures at every fully acquired source descriptor, sticky copied errors
and unrelated reused FD survival through discarded-owner GC. Partial source
acquisition/repeated-cycle/full owner and runtime gates stay open.

The [native repeated-lifetime/stale-copy matrix](../../testing/M2-native-owner-cycles.md)
implements the approved bounded-cycle obligation under M2-ID-004 / M2-KEY-002 /
M2-OPS-001/002. Four same-process role/mode workers each run one warm-up and 32
successive ordinary owners under exactly 64 FDs. Every child Wait succeeds before
one source release; all sixteen source descriptors, lifetime completion and cancel
hooks are terminal before the next admission. All old copies/caller cancels remain
retained and are exercised against later live owners with actual numeric FD reuse,
unchanged held identities/CLOEXEC and context/guard/helper/release counters. Fresh
copied revalidation, exact post-warm-up FD masks and periodic GC add bounded
correctness evidence. This leaves arbitrary schedules, partial acquisition,
unconfirmed children, indefinite soak and complete owner/runtime gates open.

The [fixed native owner partial-source matrix](../../testing/M2-native-owner-partial.md)
qualifies ordinary failed partial construction under M2-ID-004 / M2-KEY-002 /
M2-OPS-001/002. Thirty-two actual role/headroom workers leave 0–15 allocation-headroom slots under
exactly 64 FDs; fixed factory rejection precedes source/plan/executor/guard/helper
admission. Whole FD masks restore before owner finish and remain stable after
lifetime/cancel-hook completion and terminal unpublished-copy/caller-cancel checks.
All filler identities/CLOEXEC survive until explicit fixture close; fresh native
admission then completes eighteen installed helpers, copied revalidation and
ordinary source cleanup. Final GC/masks precede worker exit. No individual
source-acquisition barrier or partial-close counter is observed. Failed partial
release, internal races, arbitrary schedules and full owner/runtime gates stay open.

The [real set-ID executable matrix](../../testing/M2-native-owner-setid.md) qualifies
M2-ID-003/004 early rejection with byte-identical actual setuid/setgid test executables
and ordinary controls for both roles. Exact kernel triplets/groups/taint are observed
after exec; negatives call fixed and instrumented admission with zero resource
barriers/helpers, unchanged bounded FD masks and no shutdown root. Positive controls
confirm eighteen installed queries, one source release and lifetime/hook/FD cleanup.
Set-ID taint and triplet changes coincide, so no independent predicate or
later-credential/runtime qualification is asserted.

The [reservation v1 candidate](reservation-contract-v1.md) and
[planned native fault matrix](reservation-test-design-v1.md) refine M2-KEY-003
through R01–R20: exact shared cap, committed key-row staging, separate counter
transaction without anchor re-lock, once-only sealing, definite/ambiguous/crash
recovery, role restrictions, rotation/restore and redaction. These cases are
planned under Core #199; no database/Seal/runtime requirement is qualified.

The proposed [time-state v1 contract](time-state-contract-v1.md),
[ADR-0005](../../adr/0005-m2-durable-time-admission.md) and
[planned T01–T16 matrix](time-state-test-design-v1.md) refine M2-TIME-001,
M2-STATE-002 and related authority/crash/restore/resource gates under Core #201.
All native/public/database scenarios remain planned; portable time arithmetic or
merged documents cannot qualify durable time or broader runtime acceptance.

The [isolated UTC metadata component](../../testing/M2-time-format-components.md)
adds portable T01 pair/order/conversion and T02 positive-second arithmetic subsets
under Core #203. Its detached values, calendar oracles and host race coverage do
not establish time observation, database confirmation, session/TLS admission or
complete M2-TIME-001/M2-STATE-002 acceptance.

## Bookkeeping physical admission follow-up

The [B01–B14 Test Design](bookkeeping-schema-test-design-v1.md) refines proposed
context/history/counter/watermark DDL, function/role privileges and actual lock
ordering under Core #205. It complements R01–R20 and T01–T16 without
qualifying them. All native cases are planned; required foundation checks prove
the design documents only. Complete schema/runtime and resource gates stay open.

## IAM/STS physical admission follow-up

The [planned I01–I16 matrix](identity-state-schema-test-design-v1.md) under Core #207
refines native relational and independent public lifecycle evidence for durable
identity history, generations, trust/policy, sessions and signing-secret binding.
It supplements the admitted bookkeeping design and existing broad requirement
gates; no I/B/R/T native/public case is qualified by this design PR.

## Audit/export schema refinement

The [planned A01–A16 matrix](audit-export-schema-test-design-v1.md), under Core #209,
refines M2-AUDIT-001/002, CRASH-001/002, STATE-001, AUTH-001/002/003, OPS-001/002,
UPGRADE-001/002, RESTORE-002 and BUDGET-001 for the
[audit/export candidate](audit-export-schema-v1.md). Synthetic proposal bytes
are separately scoped in [the vector artifact](audit-record-vectors-v1.json); no
native/public scenario is recorded as passing. Existing component/M1 evidence
keeps its original schema and scope; broader #110/#112/#115/#105 gates remain open.

## Endpoint trust/cursor schema refinement

The [planned E01–E18 matrix](endpoint-trust-schema-test-design-v1.md), under Core #211,
refines STATE-002, PAYLOAD-001/002, TIME-001, KEY-001/003, BOOT-001/002, RESTORE-002,
ROTATE-001, UPGRADE-002, AUDIT-001, CRASH-002, OPS-001/002, BUDGET-001 and COMPAT-001
for the [endpoint trust/cursor candidate](endpoint-trust-schema-v1.md). None is
executed evidence. Full catalog/creator/role/version manifest, offline renewal
CLI/audit refinement and private/native/public qualification remain required.
Historical M1 and isolated payload receipts keep their exact original scope.

## Initial manifest admission refinement

The [manifest candidate](schema-manifest-v1.md),
[source descriptor](schema-source-inventory-v1.json) and
[planned M01–M16 matrix](schema-manifest-test-design-v1.md), under Core #213/#110,
refine M2-STATE/PAYLOAD/KEY/TIME/BOOT/UPGRADE/OPS/AUDIT/BUDGET admission.
Inventory reproduction checks proposal bytes only. Native creator/ACL/peer/version/
catalog faults, compiled SQL, coherent bounded startup and integration acceptance
remain unexecuted; existing B/I/A/E/R/T and historical receipts retain their scope.

The [concrete schema fixture](schema-native-fixture-v1/README.md), under Core #215,
adds [172 exact-candidate native observations](../../testing/M2-schema-native-fixture.md)
for M01/M03/M05/M06/M07/M09 and bookkeeping SQL subsets. Effective row/array-type
revocation is explicit. Zero-row DML, metadata-only synthetic counters/time and
limited catalog observations do not qualify full state/crypto/ownership or the
complete planned matrices; failed controller/installation attempts are retained.

## Symbolic catalog projection refinement

The [projection contract](catalog-projection-contract-v1.md) and
[planned C01–C14 matrix](catalog-projection-test-design-v1.md), under Core #217/#110,
refine M01/M02/M04/M07/M09–M14/M16 with two-install symbolic identity, complete
semantic/ACL fields, encoding, actual peer visibility and baseline-derived bounds.
The prior fixture remains bounded evidence only. No complete baseline, collector,
drift rejection, snapshot/lock lifetime or startup pass follows from design review;
product C13 remains separately owned by #112.

The [canonical byte component evidence](../../testing/M2-catalog-byte-components.md),
under Core #219, adds C03/C12 grammar/structural-budget subsets, independent
encoder agreement, exact digest, concurrency and focused FuzzCanonicalBytes.
No semantic field/set/profile/native-baseline or complete C03/C12 pass is claimed.

## Protected-role collector slice proposal

The [proposed slice](catalog-role-slice-v1.md) and
[RS01–RS09 Test Design](catalog-role-slice-test-design-v1.md), tracked under Core
#221/#110, refine C01/C02/C03/C04/C10/C11/C12/C14 role/membership/setting subsets
for M2-STATE-002, M2-UPGRADE-002, M2-OPS-002 and M2-BUDGET-001. All RS cases
remain planned. Required checks on this documentation do not qualify native
role defaults/visibility/byte/resource bounds, authentication, complete catalog
baseline or product C13 lifetime/pre-use behavior.

The [protected-role query component evidence](../../testing/M2-catalog-role-components.md),
under Core #223/#110, supplies selected synthetic RS02–RS09 mapper/context/cleanup
subsets. RS01 and complete RS01–RS09/C01–C14 remain planned; no native query,
peer/default/transport/resource/backend lifetime or product admission is qualified.

## Admitted disposable protected-role backend

The [backend contract](catalog-role-backend-v1.md) and
[planned BK01–BK10](catalog-role-backend-test-design-v1.md), under Core #225/#110,
refine RS06–RS09 configuration/transport/snapshot/cleanup coverage for the merged
query component. [Source-derived review](../../testing/M2-catalog-role-backend-review.md)
is not executed protocol/process/native evidence. No driver, runtime integration,
complete catalog baseline or BK/RS native pass is introduced.

## Disposable role wire/transport components

[Isolated component evidence](../../testing/M2-catalog-role-wire-guards.md), Core
#227/#110, adds selected synthetic BK03/04/06/08 pre-decode/transport subsets under
PR #226 admission. No SQL, pgx worker, parent adapter, observer, process/server
cleanup, native resource/peer or full BK/RS/C/M/startup acceptance is qualified.

## Disposable role private worker adapter

[Isolated adapter evidence](../../testing/M2-catalog-role-worker-adapter.md), Core
#229/#110, adds selected synthetic BK05/06/08/10 message, command, shared-deadline
and cleanup subsets through the existing role collector. The supplied owner is a
trusted unimplemented seam; actual worker/pgx/configuration/setup/process/pipe/
observer/native and full BK/RS/C/M/startup qualification remain separate.

## Disposable role isolated pgx worker

[Source-bound synthetic driver evidence](../../testing/M2-catalog-role-pgx-worker.md),
Core #231/#110, adds selected BK01/02/03/04/05/06/07/08/10 observations through the
real admitted driver, independent PostgreSQL encoders and merged live Session/
collector seam. Private configuration, exact timeout/setup/B00/R probes, bounded
raw conversion, one-shot dialing and driver cleanup are exercised. The effective
isolated graph, license notices, source/binary scans and cross-builds are bound
to this candidate. Actual process/controller/observer cleanup, native peers and
resource/complete BK/RS/C/M qualification remain mandatory; no release gate closes.

## Disposable role process-owner proposal

[PO01–PO12](catalog-role-process-owner-test-design-v1.md), Core #233/#110, propose
independent real host-child/pipe fault lanes and later fixed native source/peer/
controller/observer qualification. They refine BK01/03/04/05/06/07/08/09/10 without
claiming any execution. [Process/source review](../../testing/M2-catalog-role-process-owner-review.md)
binds pinned Go Unix semantics and unchanged merged-worker source/artifact evidence;
it does not implement Owner or prove actual process/server/observer disappearance.
Only reviewed bounded implementation slices may follow admission.

## Disposable role client lifecycle component

[Host lifecycle evidence](../../testing/M2-catalog-role-client-supervisor.md),
Core #235/#110, supplies selected PO02/03/05/06/07/08/09 subsets through real
children/file pipes and independent bounded streams. Client joins are distinct
from the complete Owner.Finish/fixture/server/observer predicate. Raw lifetime
staging has no frame-arrival/grammar/count authority; full PO/native and all
broader acceptance gates remain open. No new fuzz target changes the inventory.

## Disposable role frame-arrival component

[Host frame-arrival evidence](../../testing/M2-catalog-role-frame-arrival.md),
Core #237/#110, adds selected PO03/04/05/06 subsets: canonical validation before
accepted staging, fragment/prefetch budgets, local observed receive/command commit
order and joined active methods. Full Owner.Finish, fixture/controller/observer,
native/resource and complete PO/BK/RS/C/M qualification remain open. No inventory
extension is claimed.

## Combined protected-role fixture-control design

[FC01–FC14](catalog-role-fixture-control-test-design-v1.md), Core #239/#110, refine
M2-STATE-002/M2-UPGRADE-002/M2-OPS-002/M2-BUDGET-001 through the admitted
[bridge/Owner/observer/supervisor composition](catalog-role-fixture-control-v1.md).
Complete cases remain planned, with separate host and native lanes mapped to PO/BK/RS.
[Primary source review](../../testing/M2-catalog-role-fixture-control-review.md)
adds no executed syscall/process/server/native case or release authority.

The combined fixture-control design was admitted through [Core PR #240](https://github.com/gonz0w/aervium-core/pull/240),
merge `f099fb17fc8593c31f31e52a6e381c5e0ab5d7cb`.
[Host fixture and isolated observer driver evidence](../../testing/M2-catalog-role-fixture-integration.md)
is tracked by [Core #241](https://github.com/gonz0w/aervium-core/issues/241) under #110.
The batch composes both peers, bounded permits, real process joins and independent
teardown with synthetic source/kernel/server/VM authority. No new installed native
executable or native baseline is admitted; complete native/resource/runtime and
release gates remain open. GitHub owns live status, priority and dependencies.

## Admitted installed catalog fixture custody

[LC01–LC12](catalog-installed-fixture-custody-test-design-v1.md), Core #249/#110,
refine FC/PO/BK through exact manifest/seed/live-target/source/credentials,
preparation/SSH/environment and concrete server/fd-3/process/teardown ownership.
[Source/shape review](../../testing/M2-catalog-installed-fixture-custody-review.md)
checks only independent synthetic examples and immutable primary sources; no
new tool/parser/native case was executed or admitted by that historical review.
Core #250 admits the design only. [Installed byte comparisons](../../testing/M2-catalog-installed-bindings.md),
Core #251, add pre-allocation grammar, nested policy/cross-format bindings and
bounded admission/candidate stream faults. Their portable subsets do not supply
native file/ACL/kernel/FD/process/VM or installed executable admission. Full
acceptance stays open.

## Installed source lifetime and target sealing subset

[Core #253](https://github.com/gonz0w/aervium-core/issues/253) and
[source/seal evidence](../../testing/M2-catalog-installed-sources.md) map portable
LC01–03/06/11–12 subsets: fixed-source faults, root/public inventory, bounded
reads, terminal copies, pending acquisition/read/seal/close callbacks, GC roots,
no retry and cached uncertainty. Concrete FreeBSD stat/flags/ACL/descriptor/edge/
seal code is cross-built and reviewed; its pure native shape tests are unexecuted.
Actual filesystem/write/fsync/close/recovery/credential faults and five/30-second
budgets need separately admitted native candidates. No installed helper/server/
FD/VM or full LC/FC/PO/BK/RS/C/M/runtime claim.

## Root process and route subsets

[Core #255](https://github.com/gonz0w/aervium-core/issues/255) and [process evidence](../../testing/M2-catalog-root-processes.md) map LC05/07/09–12 through actual host exec/pipe/Wait/FIFO-fd3/signal and synthetic source/kernel/packet-route barriers. Mutated commands, pending methods, missing EOF/Wait, inherited writers, close uncertainty, copies/concurrent stop/join and terminal revival are covered. Literal native helper construction and one-attempt original-close are cross-reviewed only; child saved-ID/taint/SCM/FD/entry/driver, native PG and full named gates stay open.

### Packet-backed root/Owner integration subset

[Core #257 component evidence](../../testing/M2-catalog-packet-dialogues.md) maps independent endpoint/phase and real host worker cleanup to FC/LC07–12 subsets. Detached credentials/guards/observer callbacks remain synthetic; native entry, full observer/slot/controller/fixture and release acceptance remain open.

### Root controller local integration subset

[Core #259](../../testing/M2-catalog-controller.md) composes both peers, source/target/process/packet/observer joins and four conservative opening reservations with real host children and synthetic native/target/OS seams. FC05–14/LC05–12 subsets retain all full native, actual dial, same-VM and release requirements.

### Native packet primitive measurement admission

[Core #261 candidate/plan](../../testing/M2-native-packet-measurement-candidate.md) binds an opt-in exact test artifact and limited root/single-process ABI/bounds/empty/rights/cancel experiment under LC admission stage 2. Cross/build/host refusal checks are not native results; full child/parent/FD3/group/entry/PG/fixture gates remain open.

## Provisioning/operator contract refinement

The [operator v1 contract](operator-contract-v1.md) and
[OP-P01–P08 / OP-N01–N08 plan](operator-test-design-v1.md) refine M2-BOOT-001/002,
M2-OPS-001/002, M2-OWN-001/002, M2-KEY-002/003, M2-CRASH-001/002 and M2-UPGRADE-002.
They adopt existing trusted offline installation for first-account bootstrap while
preserving runtime SQL grants. Key durability, separately committed registration,
outer confirmed state and exclusive profile publication have explicit failure
cuts; retained/unknown state never authorizes replay. Portable byte/model tests
cannot qualify original root/non-root custody, actual SQL COMMIT/crypto/profile
publication, client interoperability, cleanup/resource or FreeBSD durable/OpenBSD developer acceptance.

The [portable operator protocol evidence](../../testing/M2-operator-protocol.md)
maps eight independent literal/request/profile/result/state/redaction tests to
OP-P01–P07 byte/model subsets. They open no operator targets and create no real
credentials. OP-P preservation/native-authority portions, physical phase/cleanup
ordering, OP-N01–N08 and complete M2-BOOT/OPS/CRASH acceptance remain open.

The approved [fixed installer binding](installer-binding-v1.md) adds
[focused comparison/refusal tests](../../testing/M2-installer-binding.md) for the
root-to-existing-postgres route, literal HBA database scope, inherited routing,
original credential cuts and separate native/SQL/source/process/cluster metadata.
These do not run a peer login, open native targets or qualify OP-N01/02/07.

The [2026-10-22 approved fixed database-worker source contract and focused test design](database-worker-contract-v1.md)
adds the same-identity SQL-child lifetime boundary. Pure protocol/owner/driver checks
and cross-compilation do not satisfy the native ownership/catalog/cluster or durable
provision/start/restart criteria; shared-host aggregate execution remains held.

The [installer custody source tests](../../testing/M2-installer-admission-source.md)
cover original root metadata, config snapshot timing, source/lock ordering, late
cancellation, partial/Busy cleanup and uncertain-close retention using pure seams.
Cluster byte vectors and cross-compilation supply no native or durable acceptance.

The [native installer collector and worker source](installer-native-collector-v1.md)
adds concrete retained-source and original kernel process checks, protocol2
installer native binding, shared cleanup and frozen dependency budgets. Pure
source/composition checks and cross-builds supply no native or durable acceptance.

The [durable control transaction source validation](../../testing/M2-durable-control-transactions.md)
covers fixed registration/time/attempt SQL and account-locked restart control rows,
including exact commit/rollback acknowledgements and terminal uncertainty. Pure
fixtures supply no native SQL, full state/audit hydration, worker wire/cleanup,
private crypto/time or command acceptance; existing T3/T4/T5/T7 gates remain open.

The [bounded restart source validation](../../testing/M2-durable-restart-composition.md) adds inspected pure hydration, audit, endpoint refusal, transaction framing/prefetch and parent-routing checks. Positive full certificate/private-open and real provision/restart remain unrun; compilation supplies no native or service acceptance.

The [finite atomic provision source validation](../../testing/M2-fresh-provision-source.md) covers fixed staged SQL, acknowledgement/rollback semantics and worker/parent routing with pure seams. Full positive admitted-certificate provision/restart, actual database/native execution and runtime acceptance remain unrun.

The [sustained owner/root publication source validation](../../testing/M2-service-installer-source.md)
adds pure repeated same-owner epochs, fixed request/shutdown bounds, invalid/late
transition refusal, exact root18lookup/metadata checks and file write/fsync/close
ordering/failure retention. These do not execute a native helper, crypto, worker,
database or actual file publication and do not satisfy first-release acceptance.

The [fixed producer validation](../../testing/M2-fixed-provision-producer-source.md)
adds pure ordering, every-stage refusal, shared ticket-copy consumption, exact
reservation/time/commit metadata, cleanup classification and null admission checks.
Actual generation/credential/crypto/native operations remain unexecuted.

The [connected runtime validation](../../testing/M2-durable-runtime-read-source.md)
adds inspected pure held STS/TLS stages, audit-before-response, startup/stop/signer
admission and command-routing checks. `TestDurableStatusPure` covers retained
profile mutation, original whole-action expiry during cleanup and the distinction
between successful owner-wrapper cancellation and action expiry. These metadata
and fake-session checks do not run credential parsing, crypto, listeners or native
workers. Full IAM/export reconciliation, complete positive material fixtures and
real durable provisioning/restart remain open.

The [durable IAM source validation](../../testing/M2-durable-iam-source.md) covers the connected Console IAM projections, mutation stages, exact fixed DML/framing and audit/export composition with inspected pure seams. Real authentication/private material, PostgreSQL, native ownership/cleanup and Console/browser qualification remain unrun.

## Catalog discovery source continuation

The [selected catalog source tests](../../testing/M2-catalog-scope-source.md)
exercise fixed scope, complete bookkeeping-function fields and all18 ordinary
tables/156 source columns with intercepted public metadata. Composition tests
verify one original session/context across all12 statements, final cleanup before
output and independent validation of both complete selected-family artifacts.
These cover portions of C01–C14, not full catalog or installed startup acceptance.
Remaining family extraction, bounded worker profiles and C13 continuity are
implementation gaps; native SQL/visibility/resource qualification is unrun.


## Complete installed catalog source continuation

The [complete catalog/installed composition](catalog-installed-composition-source-v1.md)
connects remaining structure/type/privilege families, bounded fixed response
profiles and C13 original-lock/snapshot/fresh-pre-use ordering. Its
[focused source checks](../../testing/M2-catalog-installed-source.md) use invented
public metadata and intercepted links, not SQL/native evidence. The original
five-second RR span and all native/activation/publication gates remain intact.
The separate root installation entry is a read-only proposal, not adopted design.
