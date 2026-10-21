# M2 private live identity lifetime owner — v1 refinement

Status: Admitted for bounded component implementation, 2026-10-10; owner @gonz0w.
Review outcome: [Core #157](https://github.com/gonz0w/aervium-core/issues/157).
Implementation gate: [Core #106](https://github.com/gonz0w/aervium-core/issues/106).
Parents: admitted [local identity contract](local-identity-contract-v1.md),
[configuration/target contract](config-target-contract-v1.md), [PRD](PRD.md), [EDD](EDD.md),
[TDD](TDD.md) and [ADR-0004](../../adr/0004-m2-local-key-custody.md).

Maintainer approval: [Core PR #158](https://github.com/gonz0w/aervium-core/pull/158),
merge `4b704fd4280a39613b04d01288544e796f195a6e`. This refinement resolves
composition of the already admitted native components. Approval permits its
bounded implementation; it does not qualify an owner, approve a new persistent
format or admit a durable command. Existing contracts and exact candidate
receipts remain authoritative.

## Ownership and package boundary

`internal/keycustody` already imports `internal/localidentity` for immutable
inventory/policy comparisons. The original private helper engine lived in
`localidentity`, where it could not import the retained source owner without a
cycle. Exposing a general runner with a caller-supplied guard would leave native
custody unproven. Move the fixed executor into `keycustody`, next to the private
native owner and its descriptor state. Do not add a general process package,
command interface, new dependency or duplicate parser/lookup policy.

Keep `localidentity` responsible for immutable inventories, detached plans and
credential/observation comparisons. Add only two pure metadata methods needed
by the relocated private engine: `Plan.ObservationQueries`, returning fresh
slices for the existing exact eighteen queries, and `Plan.CheckObservation`,
validating one indexed successful stdout with the existing comparator. Neither
method reads files, executes commands, establishes provenance or grants action
authority. Invalid/nil plans and slots outside 0–17 reject. Caller mutation of
returned query slices cannot affect the plan or later queries.

The [observation-plan component](../../testing/M2-local-identity-components.md#observation-plan-boundary-follow-up),
tracked in [Core #159](https://github.com/gonz0w/aervium-core/issues/159), implements
these two pure methods. The executor relocation is tracked in [Core #161](https://github.com/gonz0w/aervium-core/issues/161)
and [its scoped evidence](../../testing/M2-custody-helper-relocation.md). It stays
private in `keycustody`; the native owner and lifetime/config/key integration remain open.

The relocated executor retains its private command factory, cap/deadline/cleanup
semantics and slot-by-slot rejection. The future native owner constructs its
guard from actual held sources and actual kernel capture; it is never an
exported callback or caller-supplied proof. Fixture command/barrier substitutions
stay unexported in tests. Refresh relevant executor/native evidence after the
move; old successful receipts cannot qualify the changed package/candidate.

The native identity owner holds one private shared state containing its fixed
role, immutable plan, initial canonical kernel credentials, retained source
handle, executor and cancellation/cleanup state. Value copies share that state;
zero/nil, closed, invalidated or shutdown-required copies admit no result.
No source handle, executor, mutable plan or reusable validity token is exposed.
All owner/error formatting is fixed and redacted.

The [private lifetime scheduling component](../../testing/M2-private-identity-lifetime.md),
tracked in [Core #165](https://github.com/gonz0w/aervium-core/issues/165), establishes
operation serialization, cancellation-hook synchronization and sticky cleanup
ordering with host fixtures. It establishes no native admission. Its original candidate does not root terminal or failed unpublished resources.
The [isolated native composition](../../testing/M2-private-native-identity-owner.md),
tracked in [Core #167](https://github.com/gonz0w/aervium-core/issues/167), binds
actual capture/held sources/installed helper and adds strong process-lifetime
roots. Selected native admission/terminal cases do not finish #106's complete
substitution/concurrency matrix or later runtime shutdown integration.

## Two bounded implementation stages

First implement and qualify the **isolated private identity owner** under #106.
Its private constructor uses parsed config only to select the already admitted
IDs, and a private fixed writer or migrator role at the corresponding call site.
It accepts no external role flag, account name, observed credentials, source
handle, helper path, guard or observations. Synthetic tests can supply parsed
config and private fault seams. Product entrypoints cannot import an exported
admission API or consume its test-selected name as permission to operate.
This stage binds kernel/source/libc identity; it supplies no live configuration,
key, lock, target or database authority.

Then bind the owner to **held control and wrapping-key custody** under
[Core #107](https://github.com/gonz0w/aervium-core/issues/107). Maintainer approval
on 2026-10-21 permits this private source composition and focused portable tests
alongside remaining #106 qualification. The composed owner stays private and
unavailable to product entrypoints until #106 and #107 native acceptance pass.
This changes source sequencing only; #107 retains its native blocked-by #106
relationship. It authorizes no real wrapping-key access, native fixture execution,
security change or command registration. Replace the private constructor's detached
config input at that integration boundary with the configuration parsed on the
retained inspected descriptor, and revalidate that same control chain at every
owner barrier. A read-only `ReadConfig` result, whose descriptors have closed,
cannot substitute for this integration. This preserves #107's native acceptance
dependency without claiming config lifetime from #106 or acceptance from portable
source tests.

No exported startup/action guard is introduced in the first stage. Before any
later runtime use, the complete owner must also bind applicable private key
custody, target separation, environment/session locks and database identity
under their respective open gates. The migrator never opens writer-private key
material. A later database `peer:<name>` check obtains its selected name only
through the still-live, fully composed owner after fresh revalidation; copied
metadata, a cached name or successful admission in another process is insufficient.

## Private admission order

1. Reject nil/canceled/expired context, invalid parsed config, unsupported OS/ABI
   and invalid private role without spawning. Capture actual current credentials;
   reject root, taint and real/effective/saved UID disagreement with the fixed
   selected config UID before helper execution. No credential repair is allowed.
2. Open the fixed five source chains with the existing retained-source component.
   Parse the public inventories, derive the immutable plan and check the initial
   complete UID/GID/group policy. Any failure ends construction and confirms
   descriptor cleanup; there is no returned partial owner.
3. Revalidate every held source/ancestor/helper descriptor, metadata/ACL/FS/edge
   and recapture current kernel credentials. Require exact policy and agreement
   with the initial normalized credentials. Repeat this guard before and after
   each child and once after the complete sequence.
4. Run the unchanged eighteen installed `/usr/bin/getent` queries sequentially
   with one cancellation-aware five-second budget, including reserved kill/reap/
   pipe cleanup time. Parse only confirmed successful, empty-stderr output and
   stop before another child on the first slot failure. No partial observations
   survive a rejected sequence.
5. Revalidate sources and actual credentials after the complete sequence and
   compare all observations. Enter the live component state only after every
   check and confirmed child cleanup succeeds and the context is still active.

The executor keeps `/`, nil stdin, exactly `LC_ALL=C`, no extra descriptors or
credential override, stdout ≤1 MiB and stderr ≤4 KiB. The initial capture occurs
before source admission and a fresh capture follows the full sequence; each
capture also retains its existing immediate double-observation stability check.
No repeated complete helper inventory is needed for later revalidation.

Five seconds is the admitted helper-sequence budget, not a new promise that every
filesystem/kernel syscall can be interrupted. Check cancellation before/after
native barriers and reject a late result. Local bounded reads, no-follow and
nonblocking opens retain their existing profile; no unbounded pathname retry or
remote-filesystem fallback is permitted.

## Terminal lifetime and confirmed cleanup

| State | Allowed transition and result |
| --- | --- |
| Constructing | Private admission only; success enters Live; any failure enters Invalidating or Shutdown required; no partial owner/name |
| Live | Fresh revalidation permits only this component's scoped result; close, cancellation or failed source/credential guard enters Invalidating |
| Invalidating | No new result, helper sequence or operation; cancel pending work and confirm child/reader cleanup before releasing held sources |
| Closed | All owned releases confirmed; every copy remains unusable; repeated close is harmless |
| Shutdown required | Sticky cleanup uncertainty/failure; no result/retry/release success claim; retain held authority resources until controlled process shutdown |

Use short state-mutex transitions and one serialized admission/revalidation
operation. Never hold the state mutex across child wait, nor reacquire it through
the executor guard while already holding it. Define one lock order: owner
operation, then source state; source code never calls back into the owner.
An overlapping operation rejects without launching another helper or fabricating
validity. It cannot resurrect a terminal state. Closing/invalidation must be
able to mark the shared state terminal and cancel a pending sequence before
waiting for operation cleanup; it cannot wait for the executor to finish before
issuing cancellation. Results recheck state/context before delivery, so a
concurrent close/cancel cannot publish a newly admitted owner.

The original caller context bounds the owner lifetime. Install a cancellation
hook during construction so cancellation can mark terminal state, cancel the
pending executor and start the single cleanup path even when no caller makes
another method call. The executor's shorter work deadline does not become the
successful owner's lifetime context. Explicit close unregisters the hook and
synchronizes any already-running invalidation; neither hook nor close can own
a second release path. Tests must prove completion and no retained cancellation
worker after successful close or failed construction.

Each descriptor has exactly one releaser. Partial construction and ordinary
invalidations attempt all applicable closes after confirmed child cleanup.
Cache any release failure in the shared owner; a repeated close cannot turn an
earlier failure into reported success, double-close an FD or affect a reused FD.
[The source cleanup prerequisite](../../testing/M2-source-terminal-cleanup.md)
caches failed release in shared source state, including automatic invalidation.
Failed unpublished source construction has a distinct fixed private cleanup
error; the future owner must preserve it as shutdown required. That component
does not establish the owner's cancellation, child cleanup or authority lifetime.

Preserve the executor's distinction between confirmed failed execution and
unconfirmed Start/Wait/kill/pipe ownership. If its deadline expires with pending
cleanup, or release cannot be confirmed, surface the fixed shutdown-required
classification and suppress all authority. Do not declare cleanup from a sent
signal, canceled context, closed pipe or late successful exit. The surrounding
runtime must stop the process; an owner cannot restart or repair itself. In
future service integration, readiness becomes false, new work stops and the
environment lock stays held through draining/shutdown. No lock is owned or
released by this isolated stage, and no new shutdown timeout is invented here.

Root installer/base/account/NSS changes continue to require stopped application
and PostgreSQL processes and fresh admission/qualification. These cooperative
checks are not atomic protection against an active root editor or root compromise.

## Required Test Design and evidence

| Requirement | Observable cases before the corresponding component may close |
| --- | --- |
| M2-ID-001/002 | Original policy/parser cases still pass; all eighteen fresh query slices and slot bounds; mutation of detached queries/metadata never alters held comparisons |
| M2-ID-003 | Actual installed non-root writer and migrator positive admissions on patched FreeBSD; complete installed enumerations plus sixteen keyed rows; root/taint/UID/GID/group mismatch before first child; stale/truncated zero-exit observations reject |
| M2-ID-004 | Source/helper/ancestor/content/owner/mode/ACL/FS/edge substitutions at construction, every before/after-child and final/retained barrier; no later child or result; invalidation shared by every copy |
| M2-ID-004 / M2-OPS-001/002 | Earlier deadline, caller cancel, stdout/stderr caps, signal/nonzero/spawn/read/wait errors and inherited pipes; exact child/reader cleanup, sticky uncertainty, no retry; cancel/close versus completion and overlapping operations |
| M2-ID-004 / M2-KEY-002 | Partial construction and every close failure, repeated/copied close, FD reuse and bounded repeated cycles under the existing 64-FD fixture; all owned releases attempted once and terminal failures preserved |
| M2-CONFIG-002 / M2-KEY-002 | Separate #107 integration: held config/key substitution barriers and role separation; detached config cannot authorize peer lookup or an action; writer key never disclosed to migrator |
| M2-OWN-001 / M2-OPS-002 | Later target/lock/database/runtime integration: revalidate before each admission/write/new connection, no result after invalidation, readiness/drain behavior and environment lock retained until confirmed shutdown |

Host fixtures may prove engine/state concurrency and fixed rejection behavior;
only actual native capture/source/installed-helper execution qualifies the native
owner. Use synthetic disposable accounts in a dedicated VM, never host registries.
Refresh selected base/helper/libc/loader package/hash/license/advisory provenance
and ABI/build identity for that exact candidate. Record compiled/named tests,
platform/fixture-only skips and all failed attempts. Reports contain fixed IDs,
counts and digests, not source inventories, helper stdout/stderr, private data
or captured command/environment contents. Verify child/FD/fixture/listener/VM
cleanup and unchanged baseline before declaring native acceptance.

Relocating the executor requires its meaningful existing failure/cleanup tests
and native role/installed-helper cases to run at the new candidate. Add relevant
owner fault tests, focused host race verification and required full risk-sensitive
CI. Keep full native/client/extended-fuzz runtime qualification batched for the
first-slice checkpoint; portable tests/cross-builds do not close that gate.

The original design PR ran foundation/link/lint/tests/secret checks only. It changed no
product parser, fuzz inventory, workflow, runtime dependency or live system.
Core #106/#107/#105 and target/lock/database/runtime acceptance remain open;
AWS reference, dedicated AMD64 measured performance and M1/M2 release gates
retain their existing deferred/open status.

The [active-child cancellation/deadline slice](../../testing/M2-native-owner-active-child.md),
tracked in [Core #187](https://github.com/gonz0w/aervium-core/issues/187), qualifies selected
running synthetic helpers with actual native custody and installed prefixes. All eighteen slots/both
roles prove confirmed kill/reap before source release; complete concurrency and unconfirmed
termination remain open.

The [completion/concurrency slice](../../testing/M2-native-owner-completion.md),
tracked in [Core #189](https://github.com/gonz0w/aervium-core/issues/189), composes
actual native custody and installed helpers with deterministic final completion,
copied close/cancellation and overlap ordering. Arbitrary native scheduling/race
and broader owner/configuration/key acceptance remain open.

The [release/FD-reuse slice](../../testing/M2-native-owner-release.md), tracked in
[Core #191](https://github.com/gonz0w/aervium-core/issues/191), composes real close
failures at every fully acquired source descriptor with owner shutdown and
unrelated reused FD survival through copied operations/discarded-owner GC.
Partial source acquisition, repeated cycles and complete runtime acceptance remain open.

The [bounded repeated-lifetime slice](../../testing/M2-native-owner-cycles.md),
tracked in Core #193, exercises one warm-up and 32 successive close/cancel
lifetimes in each of four actual non-root workers under the 64-FD limit. Original
source cleanup and completed cancellation hooks precede each next admission;
stale copied owners/sources and caller cancellation cannot damage later owners
with actually reused descriptor slots. Stable post-warm-up FD masks and periodic
GC qualify this bounded ordinary-success sequence. Arbitrary schedules, partial
source acquisition and complete native/runtime acceptance remain open.

The [fixed-owner partial-source cleanup slice](../../testing/M2-native-owner-partial.md),
tracked in Core #195, exercises ordinary failed acquisition with 0–15 allocation-headroom slots
under exactly 64 FDs for both actual non-root roles. Whole FD masks restore before
owner finish; source-less owner callbacks and lifetime/cancellation hooks complete
without publishing authority. Filler descriptor identity/CLOEXEC and fresh
admission after fixture headroom restoration are checked. This does not observe
individual acquisition/partial-close syscalls; failed partial release, internal
acquisition races and complete native/runtime acceptance remain open.

The [real set-ID executable qualification](../../testing/M2-native-owner-setid.md),
tracked in [Core #197](https://github.com/gonz0w/aervium-core/issues/197), checks actual
exec-established taint and UID/GID triplets before any fixed-owner resource admission,
with both-role ordinary executable controls. Later credential changes and complete
owner/runtime acceptance remain open.
