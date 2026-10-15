# M2 two-peer root controller composition

Private host integration under [Core #259](https://github.com/gonz0w/aervium-core/issues/259),
parent schema gate #110. Requirements M2-STATE-002, M2-UPGRADE-002, M2-OPS-002,
M2-BUDGET-001; admitted FC05–14, PO/BK and
[LC05–12 contract](../milestones/M2-bootstrap-control-plane/catalog-installed-fixture-custody-v1.md)
and [Test Design](../milestones/M2-bootstrap-control-plane/catalog-installed-fixture-custody-test-design-v1.md).
Prerequisite Core #258 merged at `08eb58a89d608f4e4a2002b080b871514c74be55`,
full required CI 38655862011 PASS; subscription-dependent dependency review SKIPPED.
[Dated receipt](M2-catalog-controller-2026-10-14.json).

## One retained local attempt

The constructor is explicitly **host/synthetic only**. Source/server/helper
factories, target/socket guards, root profile and OS-absence callbacks cannot
admit native authority. The controller registers strong state before acquisition,
retains its original <=30-second context, then acquires actual component handles:
installed source lifetime, foreground process, sealed target, packet dialogues,
Owner/observer root processes and terminal callbacks. Copies share one result and
cleanup. Failure has an independent fixed terminal channel; callback delay or GC
cannot remove custody. There is no retry/reset/finalizer or installed command.

Require a real returned foreground process before target construction. Compare
target PID to that actual Start handle and fresh fixture ID before exclusive
source-layer sealing. Source/target/server guards surround operations; no parsed
PID reconstructs a process or authorizes a signal. Root comparison requires this
actual process PID and the exact distinct UID/GID/group-0 profile, while peer
comparison uses the seed's complete bounded IDs/groups and actual returned helper
PID. These comparisons do not establish native kernel/parent/saved-ID/taint or
PostgreSQL executable/library/socket authority.

## Both peers and four opening reservations

Run runtime then migrator. Each original <=5-second peer context starts before
helper acquisition and is limited by the outer wall. The existing packet dialogue
retains permit/acknowledgement shortening through observer/helper cleanup. Reserve
the worker opening before the Owner factory; a failed attempt consumes it.

Root constructs its own dialogue on the recorded helper endpoint. Observer entry
checks the same current dialogue, phase joined, Owner write-half EOF, matching
binding/PID and expected ledger before reserving its one opening. The completed
worker releases the active connection slot; observer then takes it. It receives
one root admit + EOF, produces independently validated ready/false/closed stdout,
and must join root-owned Start/real Wait/stdio/route/source obligations. Its backend
PID must differ from the worker's; only the separate non-signalling ESRCH observation
passes. A synthetic ESRCH callback supplies no actual OS proof.

Only after observer completion does root send observed and join its dialogue.
Then join the Owner helper and independently validate its original canonical role
slice. No next peer until these helper/observer/packet/source joins return. A
blocked real helper Wait test confirms the ledger remains two attempts/zero
completed peers even after its worker/observer protocol has finished. Successful
local execution has exactly four reserved attempts and no active connection.
No fifth opening, replacement observer, next-peer overlap or failed reservation
reuse is permitted. Native socket/admin/dial accounting still needs measurement.

## Provisional results and independent teardown

Keep both canonical candidates private until local terminal completion. Finish
joins every stored dialogue/helper, revalidates sources/target/live server, stops
only the retained foreground handle, and **always** joins its process/stdio/watch
even when stop reports an error. Final source checks, target/namespace close,
source descriptor close and controller watch join are independent obligations.
A postmaster Wait is not descendant absence or outer VM teardown. Unknown component
close/EOF/Wait records retain their own roots; the failed controller remains
rooted even if confirmed local records can release.

Second-peer, observer, source, server-stop or namespace-close failure suppresses
both returned candidates. Pending source/helper factory, helper Wait, server stop
and target close cannot be joined by a timeout, guest death or a late nil. Copied
finish runs once, returns detached candidate bytes only on completed local success,
and cannot restore a terminal failure. Caller must finish partial attempts too.
There is no native receipt publication or host VM/SSH/key release here; returned
role comparisons remain provisional until independent outer qualification.

## Test lanes and provenance

Nine focused controller families exercise both peers, ten fault modes, ordering,
reserved slots, discarded references/GC, cancellation, copies and retained factory/
Wait/stop/close callbacks. Real host children supply foreground server, Owner and
observer stdio/Start/Wait; real framed worker children execute through Collect,
Session and the packet Owner. The role golden is the independent existing 1005-byte
proposal, not a controller-generated expectation.

**Host helper FD3 is a FIFO gate.** Independent parent goroutines drive the packet
participants using synthetic credential records and separate in-memory endpoints;
the actual host helpers do not speak native packet protocols. Source descriptors,
ACL/kernel/PG target/socket, root UID/groups, observer result/OS absence and native
entry are synthetic. The source fixture substitutes typed tool metadata without
inventing a SHA-256 preimage for the frozen worker; the real bundle/source parser
remains unchanged. These tests qualify local orchestration only.

The initial lane exposed short-circuit cleanup that skipped server join on failed
stop; it also used a missing host-test argument separator and incorrectly demanded
natural EOF during failed forced teardown. Corrected cleanup independently waits
for actual callbacks and preserves EOF uncertainty. Static G115 findings led to
existing bounded positive-ID conversion and a widening PID comparison. Original
logs and retained source snapshots identify these failures; the first snapshot
postdates the initial cleanup correction and is not represented as the exact
original failed candidate. Cross-built native tests are unexecuted.

## Remaining native and release gates

No installed controller/Owner/observer entry/source/parent/SCM/saved-ID/taint/FD
profile, concrete PostgreSQL executable/library/native server constructor or live
socket/target admission is supplied. Same-VM preparation/admin teardown/SSH/setup
key revocation/collection key/transport/VM supervision remains separate. Exact
signed source/build/module/license/binary/profile/measurement-harness review must
precede any new guest execution. Then match primitive measurements and installed
entry guards before catalog collection; qualify two fresh installations/different
actual OIDs and full LC/FC/PO/BK/RS/C/M/resource/schema/durable-runtime/startup/
operator/public/browser/performance/release predicates. Broader gates remain open.
All prior code, queries, worker/observer builders/modules and historical receipts
stay unchanged. No dependency/workflow/service/deployment/live-system/native run.
AWS comparison and dedicated AMD64 performance remain deferred.
