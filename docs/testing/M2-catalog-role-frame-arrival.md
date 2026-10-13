# M2 protected-role frame-arrival component

Bounded host evidence for [Core #237](https://github.com/gonz0w/aervium-core/issues/237)
under [schema gate #110](https://github.com/gonz0w/aervium-core/issues/110).
Base: merged Core PR #236, `450c1209a47589b8d043ef4d2a726c3fc9cb2de8`.
Authority: [admitted process-owner contract](../milestones/M2-bootstrap-control-plane/catalog-role-process-owner-v1.md),
[PO Test Design](../milestones/M2-bootstrap-control-plane/catalog-role-process-owner-test-design-v1.md),
approved PRD/EDD/TDD and backend/BK/RS contracts. Requirements M2-STATE-002,
M2-UPGRADE-002, M2-OPS-002, M2-BUDGET-001.
[Source-bound receipt](M2-catalog-role-frame-arrival-2026-10-12.json).

## Result and boundary

The private `startFramedClient` seam adds `catalogworker.Arrival` before output
enters the client staging array. The validator reuses the unchanged `parse`
function, grammar limits and query shapes. Each receive observation and command
commit uses the same client mutex. Only a fully successful one-byte write arms
a reply; no state lock is held over the actual write. An observed reply during
a held write therefore fails, including when the kernel write succeeded but the
callback has not returned. The C write commits its allowance, then closes the
sole input writer before returning; a close error remains terminal even if a
closed marker arrived concurrently.

This is local observed receive/commit order. Scheduling can cause a valid worker's
response to be observed before the parent's commit and fail closed. It does not
prove when remote bytes physically entered a pipe or that message content came
from the admitted worker. Source/peer provenance and full fixture authority remain
mandatory. There is no native constructor, product caller or concrete Owner.Finish.
The existing raw client seam remains a lifecycle primitive without frame authority.

Only complete canonical frames with the correct ready/columns/row/end/closed
shape and phase enter accepted delivery. An unarmed first byte, duplicate frame,
wrong columns, excessive rows, early closed, malformed/private error frame,
partial/early EOF or byte after closed fails sticky. A partial prefetched reply
cannot cross an idle phase and be legitimized by a later command. Session retains
its independent parsing, command, Rows and collector semantic checks.

The validator uses a fixed 4096-byte incomplete-frame buffer and the existing
16384-byte accepted staging array, plus a 512-byte reader scratch. Detached
validated delivery is bounded by the same lifetime total. All observed bytes,
including fragments and paused-consumer prefetch, count toward 16384; the exact
cap permits only a one-byte EOF/overflow probe. At most 32 frames and the existing
query row ceilings are accepted. Actual valid protocol shapes are tighter than
these numeric ceilings; boundary-state arithmetic tests do not claim a valid
4096-byte frame, 16384-byte semantic stream or 32-frame collection.

Client reads now await recorded Start completion before exposing output/EOF.
Reader bytes accompanied by non-EOF error are rejected before publication.
Client join also waits for active read/write methods and their temporary context
watches after cancellation interrupts I/O. A held write callback retains custody
through GC after the child, readers and original watch have joined. These changes
still prove only client resources, not fixture/server/observer disappearance.

## Independent host evidence

Go 1.27.2 on macOS arm64; independent standard JSON/manual schemas and real test
children/file pipes. No production encoder supplies expected test messages.

| Family | Observable result |
| --- | --- |
| Both peers, real framed pipes | Unchanged Session/Collect artifact: 1005 bytes, SHA-256 `fb19ef76b9cd0d3ea43d0736bcdde7aa6de4db415d69483b418e6d36f100322d`; confirmed validated closed/EOF and client joins. Finish remains a synthetic wrapper. |
| Fragmentation | Actual child output restricted to one-byte reads; complete canonical frames delivered, no partial frame exposed. |
| Paused consumer | Real child emits unarmed partial data, early EOF, or reply/end plus next partial; reader rejects without requiring the consumer to request those bytes. Failed queue returns no output and client root stays held. |
| Delayed command commit | Real child receives command and replies while write callback is held after kernel write; no allowance, no late revival after callback return. |
| Incomplete writes | Zero/nil and full-count/error callbacks fail before commit. |
| Held writer join | Worker/reader/original-watch completion cannot let join outlive an active write and its temporary watch. |
| Fragmented validator | Independent canonical ready/four-query/closed sequence, one-byte fragments, detached unchanged bytes. |
| Order/grammar | Duplicate/noncanonical keys, invalid PID, wrong columns, row before columns, early closed, error frame, unarmed/trailing partial data reject. |
| Rows/partial boundaries | Inclusive R00 row ceiling, one-over rejection, partial EOF and prefetched next partial cannot revive. |
| Budget/redaction | Exact/one-over arithmetic at explicitly synthetic internal boundary states; no raw diagnostic through String/GoString; EOF in every incomplete phase fails. |

Focused component/race/vet/staticcheck/gosec and repository foundation checks are
recorded in the receipt. Existing CI selects its conservative profile; its actual
exact-head results belong in the PR/issue. No selector, workflow, module, SQL,
worker source manifest or fuzz inventory changes. Seventeen Core and three
Conformance fuzz targets remain the named inventory.

## Historical failures and remaining acceptance

The first component attempt exposed an existing nil-Start/EOF race; reads now
await launch completion. That failed log is retained, with no claim it describes
final sources. Earlier passing candidates before the final join/fragmentation
changes remain historical, rather than final-source evidence. An initial gosec G115 finding on int-to-byte command conversion was corrected
with a bounded fixed byte table. Staticcheck also rejected empty lock/unlock
join barriers; join now holds both method locks through endpoint closure and final
result recording. No test or analysis suppression or acceptance
weakening.

The thirty-six prior protected sources and the previous lifecycle receipt remain
unchanged. The worker builder copies an explicit whitelist that excludes these
new validator files; no private worker binary authority is updated. The native
catalog baseline remains null. Full PO01–PO12, BK/RS/C/M, native inherited writers,
installed source/OS-peer/controller bridge, actual pgx process/privileged observer,
PID linkage/accounting, discarded full Owner/fixture leases, wall-deadline teardown,
resource bounds, runtime/startup/public/operator and release qualification remain
open. Native VM reuse awaits separately reviewed inherited builder upkeep/#76;
this host evidence grants no waiver. AWS comparison and dedicated native AMD64
measured performance remain deferred. No service or live-system change.
