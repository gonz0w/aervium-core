# M2 private protected-role client supervision

Scope: isolated standard-library client lifecycle component, 2026-10-12, under
[Core #235](https://github.com/gonz0w/aervium-core/issues/235) and schema gate #110.
Base: merged Core PR #234, `741cd4e69df10db64fb6f2a200271df36b176716`.
Authority: admitted [process-owner contract](../milestones/M2-bootstrap-control-plane/catalog-role-process-owner-v1.md),
[PO Test Design](../milestones/M2-bootstrap-control-plane/catalog-role-process-owner-test-design-v1.md),
backend/BK and approved PRD/EDD/TDD. Requirements: M2-STATE-002, M2-UPGRADE-002,
M2-OPS-002, M2-BUDGET-001. [Source-bound receipt](M2-catalog-role-client-supervisor-2026-10-12.json).

## Result and boundary

`internal/catalogprocess` is a private scheduling primitive, with no exported
constructor, native launcher, Owner.Finish, observer, product caller or artifact
API. Private command/resource seams support trusted internal composition and
host-test fixtures; they supply no installed source, identity or fixture authority.
The production fixed native constructor has not been implemented. No operator
can select a command or turn a synthetic result into native admission.

A strong root registers before any resource factory/Start. Three explicitly owned
file-pipe pairs record partial acquisition. Parent ends have the original deadline;
child ends are handed to Cmd as *os.File and closed exactly once after Start.
One Wait task and independent stdout/stderr reader tasks record completion.
Cancellation wakes parent I/O before potentially blocking Kill/Close, then joins
all Start/Wait/readers/endpoint/watch obligations. No forced EOF or Kill result
substitutes for those joins. Earlier operation deadlines persist; serialized
updates prevent stale operations from extending them or undoing cancellation.

Stdout uses a fixed 16,384-byte lifetime staging array; all background/prefetched
bytes count even with a paused consumer. At the inclusive limit, a one-byte probe
can establish EOF or reject overflow; no extra byte is accepted/stored. Reads copy
detached bytes out. The first stderr byte or read failure is terminal and its
bytes are not retained. Raw diagnostics and process objects have no public output;
String/GoString redact the private client. Commands are only ordered 0123C; C
closes input exactly once before waiting for worker EOF/exit. Close errors remain
fixed/sticky even on later duplicate calls.

This raw staging primitive does **not** validate canonical frame/shape/count or
observed arrival phases. The test-only Session wrapper supplies the merged
consumption/semantic checks, without native observer authority. Future concrete
Owner composition must add validated framed delivery and command/receive ordering
before admitting the queue/collector; raw bytes cannot themselves be accepted
messages. This component cannot establish prepared SQL, real peers, source/path
custody, OS identity, backend/observer absence or complete protocol admission.

A successful join confirms only this child and its local pipe/read/watch resources
while the original deadline is live, and drops their client root. The separately
held fixture/server/observer lease is not implemented or released here. Every
failed initiated attempt keeps its strong root permanently, including after late
EOF/Wait, across copied joins and GC; no production reset/retry exists. A known
never-started preparation may drop its root only after every acquired endpoint
closes successfully. Unknown inherited writers retain failure even after all
owned reader tasks join. External controller/guest teardown is still required;
client join returning a fixed error is not the complete Owner.Finish obligation.

## Independent host verification

Nine behavior families exercise real Go test children/file pipes and explicit
barriers. The independent child uses the standard JSON encoder and handwritten
schemas/role expectations, without production frame tables/canonical encoder.
Both exact peer streams pass through the merged Session and role collector while
the actual child and readers are active, preserving the 1,005-byte golden artifact.
The test wrapper's nil Finish is client scheduling evidence only.

| Family | Observed host subset |
| --- | --- |
| BothPeersRealPipes | Live both-peer canonical streams, ordered commands and child-confirmed C EOF, original context and golden bytes/digest |
| OutputAndStderrFaults | Exact/one-over lifetime stdout, confirmed exact-limit EOF, first-byte stderr canary and nonzero exit; failed roots stay held |
| PartialPreparationAndCloseHistory | Partial endpoints at each of three pipe factories, one close per acquisition and earlier close errors preserved across duplicate closes |
| HeldStartWaitAndGC | Actual child acquisition with held Start or post-Wait callback; root retained through GC and no join until explicit callback completion |
| DeadlineAndCommandFailures | Cancellation, earlier live timer, wrong/replayed C, Start returning a partial child plus error and false/missing success observation |
| ConcurrentJoinAndBusyRegistry | Sixteen simultaneous joiners share one cleanup; a second client cannot enter while the slot/root is held |
| InheritedPipeHolderKeepsFailedRoot | An independently owned real process inherits the writer endpoints; main-child reap/forced reader completion does not release its failed root, nor does later holder exit |
| BlockedCloseAndKillRemainJoined | Real child plus held close/kill callback; GC/elapsed cancellation cannot produce a join before the callback finishes |
| RawReaderFailuresAndMissingStartup | Zero progress, negative/oversized read results, bytes plus read error and a falsely successful Start with no process; no partial read result is admitted |

The pipe holder is a separately owned sibling from the host test controller,
not a discovered native descendant. The test independently closes its control
pipe and Waits it. No guessed PID/group is signalled. Test cleanup may clear only
its own joined roots after separately controlled resources finish; no such reset
is compiled into production code. GC tests inspect actual registry retention and
held callback joins; they do not establish the full discarded-all-reference/native
fixture lease case or C13.

Component/race, focused vet/staticcheck/gosec and repository foundation/link/lint/
68 tooling regressions/secrets pass for the source-bound candidate. No new fuzz
target is introduced: this scheduling slice adds no external parser; seventeen
Core/three Conformance targets remain unchanged. Required conservative full CI
is recorded separately at the signed head, with one existing local-runner run.

Initial drafts failed compilation because the deadline mutex field was omitted,
and a test timed out because cancellation preceded confirmation that Start had
actually run. The missing field and explicit test-start barrier correct those
attempts without lowering a gate. Logs retain the earlier failed/historical scope;
subsequent callback/deadline/reader tests bind the final sources. No earlier run
is promoted into final-source evidence.

## Remaining qualification

Selected host PO02/03/05/06/07/08/09 subsets only; no full PO case closes. Frame
arrival/grammar/count enforcement, command-write faults, all source/admission
barriers, discarded-owner/fixture custody, actual pgx subprocess delivery, fixed
native installed binary/OS peer/controller bridge and privileged observer remain
later bounded work. Native filesystem/HBA/identity/clock/allocation/RSS/connection
accounting, unknown descendants, guest/operator-wall teardown and two fresh
installs with different observed OIDs need their own candidate-specific evidence.

Product/worker modules, builder, mapper/wire/Session production, SQL/fixture,
source inventory and historical receipts remain unchanged; native baseline is
null. Worker artifact hashes and its prior advisory scans are historical, not
new scans of a changed worker. Native entry first needs separately reviewed
inherited builder upkeep/#76. Full BK/RS/C/M/catalog/runtime/startup/public/operator/
release gates remain open. AWS comparison and dedicated native AMD64 measured
performance stay deferred. No new workflow, paid automation, runtime dependency,
service, VM reuse or live-system change.
