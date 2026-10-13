# M2 protected-role process owner — Test Design v1

Status: Admitted through Core PR #234. Complete PO01–PO12 cases remain planned;
selected [host lifecycle evidence](../../testing/M2-catalog-role-client-supervisor.md)
does not close a full named/native case.
Review: [Core #233](https://github.com/gonz0w/aervium-core/issues/233), under #110.
Authority: [process-owner proposal](catalog-role-process-owner-v1.md),
[admitted backend/BK](catalog-role-backend-test-design-v1.md),
[RS01–RS09](catalog-role-slice-test-design-v1.md), approved [TDD](TDD.md).
Requirements: M2-STATE-002, M2-UPGRADE-002, M2-OPS-002, M2-BUDGET-001.

## Independent lanes and observability

Use independent standard-library subprocess fixtures, byte encoders and explicit
barriers. A Go test child may substitute through an unexported seam; no shell,
arbitrary command hook or synthetic authority is reachable through production
constructors. Exercise real host processes/pipes and independently join the test
fixture, including any deliberately inherited writer. Counters/state assertions
must inspect actual child/reader/Wait/close/watch/registry completion, not merely
a nil Finish return or expected frame. Keep failures with exact candidate hashes.

Test normal both-peer streams through the unchanged Session/role collector and
its admitted golden bytes, while child/reader and controller checks remain active.
A synthetic controller result is only scheduling evidence; native authentication,
server/observer existence, HBA/ident/OS-peer, resource and teardown need their own
lanes. Receipt fields distinguish planned, passed, failed and skipped cases;
never set a native case passed because its host analogue passed.

| Case | Observable acceptance | Required lanes / BK mapping |
| --- | --- | --- |
| PO01 — launch authority | Fixed reviewed binary/path/argv/Dir/three environment entries; actual peer identity/source checks before Start, after Start and each command. Invalid path/hash/size/metadata/ACL/edge/root/taint/groups/deadline rejects without substitution. Native child has only fd 0/1/2; no retained source/key/lock leak. | Host private-command construction and rejection; native installed authority/fd inventory. BK01/06/10. |
| PO02 — partial acquisition | Fail each of three pipe creations, endpoint/deadline setup, source barrier and Start. Each acquired resource has one retained obligation; no guessed PID or fabricated backend absence. Distinguish no Start attempted from unknown/partially acquired Start. Start that blocks past cancellation keeps owner and supervisor reachable. | Host independent injected resource barriers; native failed-start/descriptor checks. BK06/08/10. |
| PO03 — live delivery and C EOF | Both exact peer artifacts while real child reads commands and stdout streams. Commands 0123C once; C closes input before child rollback/closed/EOF. Nil/short/error writes and close errors are terminal; no deadlock waiting on Wait while stdin remains open. | Host real child/pipes plus independent frame producer; native unchanged pgx worker. BK05/06/08. |
| PO04 — receive order and prefetch | Pause consumer; force ready/reply/end/closed data at each observed receive/command-commit barrier. Unarmed/duplicate/early/trailing frames fail even if prefetched. Force response during a delayed/failed command write; no response allowance from an uncommitted write. Record the local observation-order scope. | Host deterministic independent barriers; native prefetch/stream instrumentation. BK03/05/10. |
| PO05 — inclusive budgets | Exact/one-over 4096 frame bytes, 16384 lifetime accepted stdout bytes, 32 frames, and malformed scalar/count/grammar. At full cap only bounded EOF/overflow probe; no truncation, unbounded queued storage or per-query reset. First stderr byte fails, including canary/flood while consumer paused; no raw retention/public diagnostic. | Host real producers/paused consumer and memory counters; native allocation/RSS/flood measurement. BK03/04/05/09/10. |
| PO06 — independent completion | Reorder closed marker, stdout EOF, stderr EOF, Wait and reader exits; success waits for all. Nonzero/signal/missing ProcessState/Wait error rejects. Preserve an earlier close/read failure followed by nil. Exactly one Wait, one endpoint close owner and one cleanup operation across copies. | Host real children plus independent Wait/read/close fault barriers; native exit/signals. BK05/08. |
| PO07 — inherited writers | Child exits zero or nonzero while a descendant retains stdout, stderr or both. Main-child Wait and forced read closure are not descendant absence. Hold fixture/registry, kill/join known child only, then independently terminate/join inherited writers or require confirmed guest teardown. No signal to a guessed/reused PID or caller group. | Host controlled real descendant with separate authoritative cleanup; native inherited-pipe/guest shutdown. BK08/09. |
| PO08 — original deadlines | Cancel/delay at source, pipe/Start, ready, each command/read, C EOF, Wait, each reader join, source recheck and observer stage. Original monotonic bound starts before launch; earlier Query context tightens it; later contexts/wall-clock changes never renew it. Kill is not reap. No observer/new peer after expiry. | Host real timer/child blocking and deterministic clock metadata seams; native clock/dependency stalls. BK06/07/08/09. |
| PO09 — held copies and GC | Drop every returned Session/Owner reference while Start/Wait/reader/close/observer completion is held. Force GC repeatedly; registry still owns all resources and fixture slot. Concurrent/copied Close/Finish joins one cleanup; no early return, duplicate release, reuse, finalizer or late nil revival. Source restoration cannot revive failure. | Host explicit hold/release barriers and release counts; native source/custody faults. BK08/10; does not complete C13. |
| PO10 — supervisor teardown | Hold peer Finish beyond original deadline and operator wall deadline. Independent supervisor reports failure and triggers teardown while peer cleanup remains blocked. Delayed Kill/Wait/guest shutdown/host transport keeps custody; late confirmation releases only known teardown obligations and still suppresses artifact. Guest death does not join an outstanding host callback. | Host trusted synthetic supervisor with held real child/readers; native VM/process/socket/key joins. BK06/08/09/10. |
| PO11 — observer and accounting | Observer opens once only after all worker joins, requires exact single false result and its own cleanup/OS absence. Lingering/reused worker or observer PID, unknown PID after Start, failed/missing/delayed observer or ambiguous OS result fails. <=four total socket-opening attempts/connections and <=one active; denied cancel callbacks and admin lanes separately counted. No replacement or recursive observer. | Host scheduling/fixed-query/authority faults only; native actual PostgreSQL/root observer and OS PID linkage. BK07/08/10. |
| PO12 — final provenance | Bind source/query/worker/module/license/toolchain/binary/installed path/OS/package/patch/profile and actual named inventory. Reject substituted receipt or source expectation; no private PID/key/password/setting/error canaries in public results, stderr or committed receipts. Two fresh installs have different actual role OIDs. Final fixture/observer/worker/guest/socket/key teardown precedes native receipt publication. | Host binding/redaction subset; native complete candidate and teardown. BK10; full RS/C/M remain separate. |

## Closure and required qualification

This proposal closes only its bounded design-review issue after required foundation
checks and maintainer admission. It does not claim PO execution. The source review
records pinned local Go process behavior and unchanged worker/source authority;
it is neither an actual syscall/child trace nor a new worker advisory scan.

After admission, pick up reviewed implementation slices: private portable
supervision/real child faults, fixed native launcher/source-peer/controller bridge,
privileged absence observer, separately reviewed builder upkeep and native matrix.
Do not use the identity helper's WaitDelay/cleanup-reserve behavior as database
worker acceptance: the worker has streaming/C EOF, independent file pipes and
mandatory server/observer disappearance under its original deadline.

Native entry remains blocked by #76 upkeep and exact candidate custody; full
BK01–BK10/RS01–RS09, C13 lifetime, C01–C14 projection, M01–M16 schema, native
resource/public/operator/startup/release gates stay open. AWS comparison and
dedicated native AMD64 measured performance remain deferred. No production entry,
service, new workflow, paid automation or runtime dependency is added.

Core #235 adds selected host PO02/03/05/06/07/08/09 client scheduling subsets:
real children/file pipes, lifetime stdout/stderr rejection, C EOF, independent
Wait/readers, partial acquisitions and held callbacks/roots. No frame-arrival
queue, actual native descendant/authority, controller/observer or complete case
is qualified; the source-bound receipt records remaining limits explicitly.

Core #237 adds selected host PO03/04/05/06 subsets through
[frame-arrival evidence](../../testing/M2-catalog-role-frame-arrival.md): actual
fragmented children, paused consumers, partial/unarmed/trailing rejection, held
write commits and joined methods. Budget arithmetic uses explicitly synthetic
boundary states where the admitted semantic shapes are tighter. No complete PO
or native case is closed.

The proposed [FC01–FC14 combined design](catalog-role-fixture-control-test-design-v1.md),
Core #239, details controller credentials/packet/FD/deadline, full Owner/observer
and independent supervisor lanes together. Every FC case is planned; this
refinement supplies no complete PO/native result.
