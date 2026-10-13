# M2 isolated protected-role worker adapter

Scope: portable private protocol/Session component, 2026-10-12, under
[Core #229](https://github.com/gonz0w/aervium-core/issues/229) and schema gate #110.
Base: merged [Core PR #228](https://github.com/gonz0w/aervium-core/pull/228),
`b10224170c3a8c943c5ee3032e866e026861c523`. Authority: admitted
[backend contract](../milestones/M2-bootstrap-control-plane/catalog-role-backend-v1.md),
[BK Test Design](../milestones/M2-bootstrap-control-plane/catalog-role-backend-test-design-v1.md),
[role slice](../milestones/M2-bootstrap-control-plane/catalog-role-slice-v1.md),
and approved PRD/EDD/TDD. Requirements: M2-STATE-002, M2-UPGRADE-002,
M2-OPS-002, M2-BUDGET-001. [Source-bound receipt](M2-catalog-role-worker-adapter-2026-10-12.json).

## Result and boundary

`internal/catalogworker` implements the parent Session/Rows interface consumed by
`catalogroles.Collect`. It accepts only the exact next embedded R00–R03 query,
sends `0/1/2/3/C`, validates the private ready/columns/row/end/error/closed
protocol and copies detached string/bool/int64/null observations. The small
`catalogroles.QueryText` accessor shares existing embedded SQL without copying
or changing its bytes. Product modules and existing mapper/wire sources stay unchanged.

Frames are canonical ASCII JSON with LF and exact keys. The bounded reader
checks inclusive 4,096 frame bytes, 16,384 lifetime stdout bytes and 32 frames;
canonical validation additionally bounds depth 3, nodes 64, container 11 and
string bytes 28 before JSON decoding. Columns/order/types and per-query row caps
are fixed. R01 int4 values are range-checked before semantic int64 conversion;
R00 count is int64. NULL is retained only for text; it cannot manufacture a known
role. Rows.Close drains only the current bounded reply, including unscanned
rejection rows. This does not admit a forbidden row or failed role predicate.

The context already begins before launch and has a live deadline within five
seconds. There is no new attempt timer. Query contexts may tighten that deadline;
original/query cancellation remains terminal across copies. Callback count is
bounded by four queries; Close stops or joins every callback. It requests normal
close only after four completed/drained replies, then requires the closed frame,
clean EOF and a trusted owner confirmation before a still-live deadline. Early
close, framing/command failures or uncertain cleanup remain sticky; no retry,
finalizer, elapsed-time release or successful late artifact exists.

The required Owner is an exclusively supplied trusted controller seam, **not
implemented here**. Read/Write must honor the shared context and real I/O budgets.
Finish must join process/Wait/readers/pipes, verify empty stderr and driver cleanup,
then independently confirm server and observer disappearance under the admitted
native contract. A worker marker, private PID or a synthetic nil Finish cannot
establish those facts. PID zero on partial startup supplies no absence authority.
Failure keeps the owner reachable through retained Session handles; the caller
must retain those handles and target custody. This component does not keep an
abandoned owner alive through a separate registry or prove discarded-owner GC.
The underlying owner must cancel blocked I/O and retain uncertainty independently.

## Verification

Ten named regression families use independently written schemas and Go's standard
JSON encoder, without the production schema table/canonical encoder:

| Family | Observed portable behavior |
| --- | --- |
| BothPeersCollectorGolden | Both exact peers produce the admitted 1,005-byte artifact and SHA-256; commands 0123C, one Finish and unchanged original deadlines |
| ExactFrameGrammarAndTypes | Exact keys, canonical grammar, private PID/int64/int4 boundaries, NULL, columns and fixed error codes; malformed types/keys/numbers reject |
| LineAndLifetimeBounds | Exact/one-over byte/frame lifetime counters; zero progress, bytes plus error and incomplete lines reject without partial data |
| EveryTruncationAndUnsolicitedFrame | Every proper prefix of the complete stream and wrong-phase frames reject with one terminal cleanup request |
| CommandOrderPartialRowsAndTerminalCopies | Altered/next/replayed/concurrent-active SQL, failed writes, partial Rows, detached columns/scalars and copied terminal handles |
| RowsFailuresAndSemanticDenials | Invalid/missing/extra fields and rows, NULL role, first forbidden row, worker error; no partially assigned Scan destinations; independent row caps |
| CleanupEvidenceAndStickyFailure | Owner failure, missing closed marker, trailing bytes, failed EOF and cancellation during Finish suppress artifacts; blocked Finish holds both collector and copied Close |
| OriginalAndEarlierDeadlines | Invalid startup contexts acquire no I/O; earlier query deadlines persist, cancellation rejects setup/read/close paths |
| IndependentConcurrentOwners | 32 independent collector owners, four concurrent copied closes per owner, no cross-owner state or duplicate Finish |
| CanceledBlockedIOAndJoinedWatches | Cancellation and an actual earlier-context timer interrupt blocked reads; concurrent Close joins and callback completion remain mandatory |

Component and race tests, focused vet/staticcheck/gosec and foundation/link/lint/
tooling regressions/secrets pass. The new `FuzzPrivateFrames` target uses four
workers for 30 seconds: fixed errors/no partial frame and an independent standard
JSON decode/re-encode/key/phase oracle. The receipt records final executions and
source hashes. The existing full lane includes this seventeenth Core target;
historical eleven-target M1 evidence remains unchanged.

An initial analysis attempt found a guarded int-to-byte conversion (G115),
identical double-Close test expressions (SA4000) and incomplete test cancellation
paths (lostcancel). Fixed commands, separately captured close results and explicit
cancel cleanup correct them; there are no suppressions or lowered gates. The
first component/race runs passed; final checks bind the revised sources.

## Remaining qualification

This is selected **synthetic BK05/06/08/10** coverage. It checks phase/order when
frames are consumed; actual unsolicited-arrival/prefetch timing, stderr/Wait/signal
behavior, pipe/background allocation/RSS and real owner cleanup require process
integration. Synthetic streams contain no real worker, SQL, peer authentication,
prepared transaction, socket, server, administrator observer or native custody.
The wire guards from PR #228 are not yet composed with a pgx worker. No complete
BK/RS/C/M, full catalog, startup, durable runtime or release gate closes here.

Next: the isolated admitted pgx worker's explicit environment/configuration,
B00/setup/snapshot, fixed SQL, detached messages and process/controller owner,
with reconciled effective modules/licenses/scans. Native entry first requires
separately reviewed inherited builder upkeep/#76. Keep the source inventory's
native baseline null. AWS comparison and dedicated AMD64 performance stay deferred.
No new workflow, paid automation, dependency, service or live-system change.
