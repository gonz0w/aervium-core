# M2 disposable protected-role backend — Test Design v1

Status: Admitted through Core PR #226, 2026-10-12. Full BK01–BK10 remain planned;
[isolated wire/transport evidence](../../testing/M2-catalog-role-wire-guards.md)
adds selected synthetic BK03/04/06/08 subsets without backend/native qualification.
Review: [Core #225](https://github.com/gonz0w/aervium-core/issues/225) under #110.
Authority: [backend contract](catalog-role-backend-v1.md),
[role RS01–RS09](catalog-role-slice-test-design-v1.md),
[projection C01–C14](catalog-projection-test-design-v1.md), approved [TDD](TDD.md).
Requirements: M2-STATE-002, M2-UPGRADE-002, M2-OPS-002, M2-BUDGET-001.

## Implementation and qualification sequence

After design admission, build the isolated worker/parent adapter and fixed B00/
setup bytes, using the admitted source graph; product modules stay unchanged.
Exercise synthetic protocol, process/pipe and controller faults locally with
independent encoders and exact boundary counters. Reconcile the actual effective
module/import graph, notices, source and binary advisory scans. Preserve any
failed test/scan/build candidate separately. No implementation or BK native result
is included in the design review receipt.

Native entry additionally requires separately reviewed builder upkeep. Run only
fresh disposable verified FreeBSD/PostgreSQL 18.6 fixtures, both installed OS
peers, and two installations with actual different role OIDs. A root/controller
observer is explicitly privileged evidence; ordinary peers receive no new grants.
Bind exact signed source, query/setup bytes, isolated module lock, worker binary,
controller, package/patch/advisory/profile hashes to each run. Record actual
pass/fail/skip per named case; a mock success is not a native cleanup proof.

| Case | Observable criteria and required lanes |
| --- | --- |
| BK01 — explicit configuration | Synthetic and native: each allowed peer connects only to the fixed socket/database; any extra environment key, including empty HOME/PG*, rejects before parser/dial. Hostile home TLS/service/password canaries are never accessed; base-directory metadata probes and /dev/null read are separately recorded. Alternate network/socket/role/auth/protocol/fallback/hooks fail, with no credential exchange. Actual HBA/ident and wrong OS peer prove identity independently of require_auth=none. |
| BK02 — setup and snapshot | Synthetic and native: exact startup/setup/B00 bytes and nine ordered true predicates; each false/missing/extra/type/row/status error rejects before R00. All R00–R03 use one read-only repeatable-read transaction, no cached/batched/concurrent query. Native writes reject; both real peers' visibility/defaults reconcile independently. Do not infer role-DDL fencing. |
| BK03 — allocation boundaries | Independent synthetic frames: exact/one-over socket RX/TX/body/frame limits; malformed signed lengths, declared 65,535 DataRow/RowDescription fields in a tiny body, invalid field lengths/NULL/trailing bytes reject before driver field allocation or conversion. Fragment every header/body, coalesce frames and force background prefetch. Native measure actual client allocations/RSS; a downstream Scan error is not a pre-decode pass. |
| BK04 — exact result bytes | Independent synthetic and native: every B00/R00–R03 ordered field/type OID/text format, exact derived row/description limits and one-over, expected+1 and missing/duplicate rows. Bool t/f, minimal int64 and exact names; NULL preserved. Wrong scalar/OID/type/count/column/partial reply fails, no coercion/truncation/dropped fields. Unread forbidden rows still trigger rejection. |
| BK05 — private frames | Independent synthetic worker: each exact key set/state transition, canonical grammar and pipe frame/total/count limits at boundary and one-over; malformed/duplicate/noncanonical/missing/unsolicited/trailing frames, stderr, early EOF/nonzero/signal exit reject. Commands accept only ordered 0/1/2/3/C; no SQL or dynamic command channel. Each copied value is detached from reused driver buffers. |
| BK06 — shared deadline | Synthetic and native: earlier caller deadline and five-second budget begin before launch and include setup, all probes, drain/rollback, worker exit and observer cleanup. Delay/cancel each stage independently; verify remaining timeout values never increase, zero rejects, no query renews. Background cleanup that lasts beyond five seconds is failed, never a successful late artifact. |
| BK07 — connection accounting | Synthetic and native: one primary dial per peer, fixed unix address; automatic cancel attempts and every extra/fallback/network dial are denied before opening. Two peers plus two after-close observers <=four connections/attempts, <=one active; count administrative setup/fault lanes separately and prove no overlap. Failure has no retry or replacement observer. |
| BK08 — confirmed cleanup | Synthetic and native: rollback acknowledgement/Ready I, underlying close error history, CleanupDone, closed marker, zero Wait and pipe EOF/reader exit, then private backend PID absence and observer cleanup. Inject missing acknowledgements, delayed workers/EOF, failed starts with partially acquired resources, prior close error followed by nil, server backend lingering/PID reuse, missing/failed observer and discarded Session copies/GC. No early release or artifact; custody survives until confirmed teardown. |
| BK09 — terminal wall/resource faults | Native: slow/hostile unrelated shared catalogs, huge forbidden settings and notice/status floods; measure RSS/wall/bytes/frames/connection use. Operator deadline triggers kill/join/guest shutdown; delayed/unconfirmed shutdown remains terminal with held custody. Baseline restoration never revives a failed owner. Do not turn LIMIT or elapsed time into a resource/cleanup pass. |
| BK10 — provenance/redaction/teardown | Synthetic and native: wrong source/query/setup/module/binary/OS/patch/target authority fails; no partial profile replaces complete descriptor. Name/setting/password/error canaries absent from public results, stderr and receipts; private PID/OID linkage stays private. Confirm fixture PostgreSQL/observer/worker/guest/socket/process/key teardown and unchanged protected source hashes before publishing evidence. |

## Coverage mapping and closure

BK01/02/04/10 refine RS01/06/09; BK03/04/05 refine RS07; BK06/07/08/09
refine RS08. All other native RS02–RS05 mutations still require their original
role/membership/settings cases. BK results never substitute for C13 live custody,
full catalog C01–C14, complete M01–M16, password absence or product/release gates.

The design issue can close only after foundation checks and maintainer admission.
Implementation, native qualification and builder upkeep are later bounded work;
#108/#109/#111/#112/#119 and broader #110/#105 remain open. AWS and dedicated
AMD64 measured performance remain deferred. No paid automation or tracking service.

The [isolated private adapter](../../testing/M2-catalog-role-worker-adapter.md),
Core #229, adds synthetic message-consumption/command, context/callback and
held-cleanup subsets of BK05/06/08/10 through the existing role mapper. No actual
process/driver/observer owner is supplied; full BK and native qualifications
remain planned. Historical wire/source receipts retain their exact scopes.

The [isolated pgx worker evidence](../../testing/M2-catalog-role-pgx-worker.md),
Core #231, supplies selected synthetic BK01/02/03/04/05/06/07/08/10 observations:
real admitted driver, independent protocol bytes, exact setup and B00/R queries,
fragmentation, live Session/collector integration, environment/dial rejection,
deadlines and sticky raw-close failures. Private launch/command-EOF refinement is
specified in the backend contract. Native syscall/HBA/peer/resource measurements,
actual worker-process/Owner/observer custody and complete named cases remain open.
The four-runtime/fifteen-selected effective graph and scans are candidate-specific;
earlier admission/review graph evidence remains historical.

The proposed [process-owner Test Design](catalog-role-process-owner-test-design-v1.md),
Core #233, decomposes the missing launch/pipe/Wait/held-custody/controller boundary
into PO01–PO12 host/native lanes mapped to BK. All PO cases are planned; primary
source review is not process execution, observer authority or BK qualification.
