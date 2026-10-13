# M2 disposable protected-role process owner — v1

Status: Admitted through [Core PR #234](https://github.com/gonz0w/aervium-core/pull/234),
merge `741cd4e69df10db64fb6f2a200271df36b176716`, 2026-10-12.
The native launcher/full Owner/controller/observer remain unimplemented.
Review: [Core #233](https://github.com/gonz0w/aervium-core/issues/233), under
[schema gate #110](https://github.com/gonz0w/aervium-core/issues/110).
Requirements: M2-STATE-002, M2-UPGRADE-002, M2-OPS-002, M2-BUDGET-001.
Authority: approved [PRD](PRD.md), [EDD](EDD.md), [TDD](TDD.md),
[admitted backend](catalog-role-backend-v1.md),
[BK Test Design](catalog-role-backend-test-design-v1.md),
[local identity/source contract](local-identity-contract-v1.md),
[role slice](catalog-role-slice-v1.md) and
[process-owner Test Design](catalog-role-process-owner-test-design-v1.md).
[Source review](../../testing/M2-catalog-role-process-owner-review.md).

## Outcome and scope

Specify the missing concrete owner behind `catalogworker.Owner`. The merged
[pgx worker](../../testing/M2-catalog-role-pgx-worker.md) confirms only its own
driver boundary. Parent-side launch, Wait, pipes and separately privileged
fixture/server/observer custody must be established independently before Collect
may publish an artifact. Reuse the existing private Session/Rows interface and
fixed worker protocol; add no product driver, operator CLI or public launch API.

The first native profile is the existing disposable FreeBSD/amd64 fixture, with
PostgreSQL 18.6, OS accounts `aervium`/`aervium_migrate` and peer logins
`aervium_runtime`/`aervium_migrator`. The trusted fixture controller enters each
OS identity separately; the peer owner never switches credentials. Host synthetic
children qualify supervision behavior only. FreeBSD arm64 cross-build evidence
is not a newly admitted native profile; OpenBSD durable support remains separate.
Dedicated AMD64 measured performance and AWS reference work stay deferred.

## Two ownership levels

The peer-local owner owns one worker process, three private pipes, its Session,
source descriptors, cancellation watches and exactly one Wait result. It runs
as the already-checked non-root fixture identity. It cannot open an administrator
connection or grant its worker authority from matching message contents.

The separately trusted fixture controller owns guest/cluster/socket/HBA/ident
and OS-peer provenance, the overall collection lease, observer execution and
final guest/process/socket/SSH-key teardown. It retains those resources across
both sequential peer attempts. Completing one peer releases only that peer's
exclusive collection slot; it does not tear down or release the whole fixture.
No next peer is admitted until preceding worker and observer cleanup is confirmed.

The implementation must bind both levels through private concrete authority,
never a caller-supplied callback, path, receipt, PID, boolean or reusable token.
An internal test seam may substitute synthetic authorities; its result must be
marked synthetic and cannot admit native collection. The native controller bridge
still needs its own reviewed implementation/transport binding: authenticated
fixture identity, attempt identity, exact peer, held target and recorded worker/
observer linkage. Unbound or missing bridge authority fails closed. This document
does not invent a command/RPC format or authorize an ordinary peer to act as root.

## Launch and source admission

The proposed fixed native worker path is
`/usr/local/libexec/aervium-schema-role-worker-v1`, inside the disposable guest.
There is no path search, alternate binary, shell, command string or runtime
installer. Installer/source-custody implementation and native filesystem evidence
are separate work after admission and builder upkeep. No file is installed here.

Use a retained no-follow regular-file descriptor and safe walked ancestors under
the admitted local filesystem/ACL policies. The leaf is root/GID 0, exactly 0555,
single-link, with no non-owner mutation or set-ID bits; ancestors are root/GID 0
and permit no non-owner mutation or unadmitted ACL/flags. Retained descriptors
are close-on-exec. Capture and revalidate file identity, metadata, digest and
walked edges before Start, after Start, before/after each command and at cleanup.
The same kernel/source checks bind the selected OS UID/GID/groups and reject
root, taint, altered groups and real/effective/saved-ID disagreement. Database
role names alone cannot establish the installed OS identity.

The first proposed FreeBSD/amd64 binary authority is the unchanged
[merged worker receipt](../../testing/M2-catalog-role-pgx-worker-2026-10-12.json):
SHA-256 `c47d209f1d8f1ba9e21348a7b3db9caed0f26fea6e0ea08163d9d537007fb603`,
exactly 14,323,979 bytes, CGO disabled. Bind its copied Core/worker sources,
module locks, archive/license graph, build flags, toolchain and notices from that
receipt. A future binary or profile needs reviewed replacement evidence; neither
an observed file's own digest nor a user-supplied receipt sets the expectation.
Keep the Core BSD license and runtime THIRD_PARTY_NOTICES with private distribution.
Dated clean scans do not waive current builder/guest advisory entry gates.

Execution is by the absolute fixed path under trusted immutable root-owned
installation custody, with edge/digest revalidation. This is not descriptor-bound
fexecve or proof against a malicious root changing and restoring a binary during
exec. Hostile root is outside the trusted fixture boundary; a detected source/
edge change is terminal and requires retained teardown custody. Native tests must
verify the installed policy and record this limitation rather than claim an
atomic path-to-executed-bytes guarantee from pre/post hashes.

Construct the command privately with working directory `/`, exactly the existing
three environment entries, and argv consisting only of the fixed executable,
fixed peer and minimal decimal original absolute deadline in Unix nanoseconds.
No inherited environment, ExtraFiles, credential override or arbitrary SysProcAttr
is admitted. The process inherits only its three standard pipe descriptors;
fixture/source/key/lock descriptors must not leak. Never print Cmd, raw spawn/
Wait errors, protocol objects or the private deadline/PID metadata.

## Pipes, streaming and completion

Create and record ownership of all three `os.Pipe` pairs explicitly before Start.
Pass the child ends as `*os.File` stdin/stdout/stderr; close the parent's copies of
those child ends after Start returns, on either outcome, recording close errors.
The parent holds the stdin writer and stdout/stderr readers. They must be
pollable with deadlines; inability to establish deadlines rejects before Start.
Use no automatic os/exec copying loops, StdoutPipe/StderrPipe convenience ownership,
Output/CombinedOutput or unbounded diagnostic capture.

With caller-owned file pipes, Cmd.Wait establishes process completion but does
not join parent readers. Start exactly one stdout reader, one stderr reader and
one Wait task, and record each completion independently. No second Wait or
Process.Release substitutes for successful reap. Graceful process completion
requires a non-nil successful ProcessState and nil Wait error; nonzero/signal/
unknown/missing state is a failed collection even after eventual confirmed reap.

The stdout reader uses bounded fixed storage, checks each canonical frame before
queueing it and counts all received/prefetched data for the lifetime. Reuse the
admitted grammar, shape and inclusive frame/byte/count limits; do not make a second
per-query budget or silently discard overflow. Stored/accepted stdout remains
<=16,384 bytes, <=32 frames and <=4,096 bytes per frame. At an exact byte limit,
an explicit one-byte EOF probe may only distinguish EOF from terminal overflow;
an observed extra byte is failed evidence, never an accepted 16,385-byte stream.
Do not read an unlimited queue while a consumer is paused.

Command and observed-receive phase checks share one serialized owner state.
Only ordered 0/1/2/3/C is writable. A command advances the response allowance only
after its full one-byte write succeeds. Observed ready, reply columns/rows/end,
closed and EOF must belong to that allowance; prefetch observed in an unarmed
phase, extra buffered replies, duplicate/early closed, frames after closed or
trailing bytes fail. Keep the Session's independent semantic/state checks too.
Tests must force prefetch before command commit and while consumers are paused.
This proves local observed receive/commit ordering, not the unobservable instant
at which a remote writer placed bytes into a pipe; trusted worker provenance and
its command checks remain mandatory. No causal claim comes from JSON alone.

The stderr reader retains no raw bytes: the first byte, read error or forced
reader closure is terminal. It must still be stopped and joined. Empty means
confirmed clean EOF with zero observed bytes, not a nil diagnostic buffer or a
reader canceled before it could finish. Both stdout and stderr must reach clean
EOF and their reader tasks exit for graceful success. Joining a forcibly closed
reader does not prove an inherited writer/descendant disappeared.

Writing C also closes the sole command writer, exactly once, before expecting
closed/EOF. Record this close result. Never keep the command writer alive until
Wait: the admitted worker deliberately waits for command EOF before rollback.
All endpoint, write, read and close errors are sticky; a duplicate nil close cannot
overwrite an earlier failure. A closed frame, stdout EOF or worker exit alone is
insufficient. Join all in-flight I/O and watches without holding a state mutex
that they need; cancellation must interrupt I/O before waiting on operation locks.

## One original deadline and terminal failure

Start the original attempt context before attempt source revalidation, pipe
creation or process launch. Its deadline is the earlier caller deadline or
admitted five-second bound. Keep the parent's monotonic timer authoritative;
the worker's absolute clock serialization does not renew it. All setup, R probes,
C/EOF/rollback, Wait/readers, source checks and observer cleanup share it. An earlier
Query context tightens owner I/O and cancellation too; later/absent deadlines
cannot extend it. No failed copy, next query, observer or retry starts a new timer.

Register a strong owner/fixture custody entry before acquiring attempt resources
or initiating Start. It is the authoritative record of every acquired descriptor,
process, reader, Wait/watch and controller obligation. It survives discarded
Session/Owner copies, errors, context cancellation and GC. At most one collection
slot is active; copied Close/Finish calls join one cleanup operation and cannot
release twice. Finalizers, elapsed time, late nil callbacks and baseline restoration
cannot revive an attempt. No public registry enumeration or foreign PID kill API.

Cancellation/error first marks the attempt irreversibly failed, cancels blocked
I/O, closes command input and terminates the exclusively owned child if live.
Only that retained process handle may be signalled; never signal a parsed server
PID, a released/reaped PID, a guessed process group or the caller's group. A Kill
result is not Wait evidence. Unjoined Start/Wait/read/close/watch calls retain the
registry and fixture lease. Unknown inherited writers/descendants also retain
fixture custody even if the main child was reaped.

| State | Work allowed | Required completion before leaving |
| --- | --- | --- |
| Registered | Source/identity checks and one pipe/Start attempt | Every partial acquisition recorded; never-started rejection can close its known resources |
| Running | Fixed commands and bounded streaming | Original context and source/target/peer authority remain live |
| Client joining | No new query/child | C EOF, closed frame, zero Wait, both clean pipe EOFs, reader/watch/endpoint joins and source revalidation |
| Absence checking | One planned privileged observer only | Worker backend absent, observer client/process cleanup and its OS-process absence |
| Complete | Publish this peer's detached slice only | Every predicate true while original deadline live; release the peer slot once |
| Failed / held | Kill/join or separately trusted fixture teardown only | Actual obligations confirmed gone; no artifact, retry or next peer |

Failure may be reported as terminal status by the independent fixture supervisor
while peer Finish is blocked. Finish itself must not return early on cancellation
or an elapsed timeout while its Start/Wait/readers/cleanup are unjoined. Confirmed
failed cleanup returns only the fixed cleanup error; it can never return a late
success or resurrect a Session. If a call cannot be joined, keep it and fixture
custody held while the independent supervisor performs teardown.

The operator's admitted absolute 30-second wall deadline is started before launch,
not renewed when failure begins. Its expiry triggers owned kill/join and disposable
guest shutdown; it does not authorize release at second 30. A delayed/unconfirmed
shutdown remains held. Guest death must be confirmed by the independently owned
VM/host process and transport joins, guest-resource/socket disappearance and key
teardown. Guest death cannot establish that a still-running host callback joined;
retain those host resources until their own completion. If the peer owner dies
with the guest, its collection fails; the external controller may finalize only
the separately confirmed teardown record, never pretend Finish returned success.

## Server and observer authority

After graceful client joining, the trusted controller uses the admitted single
fixed pg_stat_activity absence query for the private ready PID. Require one false
boolean, exact target/protocol/identity and bounded observer setup/rollback/close/
Wait/EOF under the original deadline. It then independently checks the observer's
OS-process absence with the non-signalling ESRCH rule. PID linkage/reuse and source
custody need native proof; a supplied boolean or synthetic callback proves none.
The observer implementation/profile remains a separate reviewed slice.

No administrator observer starts before worker joining; no next peer starts before
observer exit. Preserve <=four database socket-opening attempts/connections per
fixture, sequential with <=one active, and separately count denied cancel dials
and administrative setup/fault lanes. Failed openings are terminal and never
replaced. An observer for cleanup after a failed peer is permitted only if its PID
is already validated, all client joins are confirmed and original budget remains;
it consumes the single planned observer slot and cannot make collection succeed.
Missing PID after initiated Start, uncertain process cleanup or expired budget
requires fixture teardown instead of an invented absence query or late observer.
PID zero proves no database absence. Only an independently confirmed never-started
attempt may close known pre-launch resources without backend observation.

Release the retained peer entry only after successful full proof or confirmed
failed-attempt teardown; the failed result remains sticky. The outer fixture
controller retains guest/target custody until both peers and final teardown are
confirmed. Publish native receipts only after that final teardown, preserving
failed/skipped cases, package/OS/advisory/profile hashes and private-data redaction.

## Implementation and admission sequence

After review, implement a bounded private supervision engine and independent real
child/pipe fault tests on the host, without a product entry point or native claims.
Then review/bind the fixed native launcher, installed source/peer custody and
controller bridge; implement the privileged absence observer as its own bounded
slice. Test each final source before native execution. Preserve the existing
worker module/import/license graph and rescan whenever its actual sources change.

Before VM reuse, separately admit inherited builder/dependency upkeep under
[#76](https://github.com/gonz0w/aervium-core/issues/76), retaining Python/expat
findings and historical failed/skipped receipts. Later run two fresh exact
installations with different observed role OIDs, both real peers and full BK/RS
fault/resource/teardown evidence. No native gate, full catalog baseline, persistent
runtime, startup, public/operator or release acceptance closes from this design.
No new Actions workflow, paid automation, runtime dependency, service or live-system
change. AWS comparison and dedicated native AMD64 performance remain deferred.

The [isolated client lifecycle component](../../testing/M2-catalog-role-client-supervisor.md),
under [Core #235](https://github.com/gonz0w/aervium-core/issues/235), adds selected
host process/file-pipe/Wait/cancellation/held-root subsets. It is raw bounded
staging, not the validated frame-arrival queue or native Owner.Finish. No native
constructor, source/peer/fixture bridge or administrator observer is supplied.

The [frame-arrival component](../../testing/M2-catalog-role-frame-arrival.md),
Core #237, refines the private client seam with canonical shape/budget/order checks
before accepted delivery. Local observation order is distinct from physical
remote-write causality and native authority; full Owner composition remains open.

The [combined fixture-control proposal](catalog-role-fixture-control-v1.md),
Core #239, now specifies the previously missing bridge, observer and supervisor
refinement together. It is pending maintainer admission; new tools, native ABI
and installed authority are not admitted by this link. The worker launch policy
and existing component evidence retain their exact scopes.
