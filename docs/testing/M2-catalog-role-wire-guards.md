# M2 protected-role protocol and transport guards

Date: 2026-10-12. Bounded component [Core #227](https://github.com/gonz0w/aervium-core/issues/227),
under schema gate #110. Authority: the [backend contract](../milestones/M2-bootstrap-control-plane/catalog-role-backend-v1.md)
and [BK Test Design](../milestones/M2-bootstrap-control-plane/catalog-role-backend-test-design-v1.md),
admitted in Core PR #226 at `7f816e637489f31df9431302937231417c3bdc8c`.
Requirements: M2-STATE-002, M2-UPGRADE-002, M2-OPS-002, M2-BUDGET-001.
The [source-bound receipt](M2-catalog-role-wire-guards-2026-10-12.json) preserves
hashes, focused observations, failed draft tests and limits.

## Result and integration boundary

`internal/catalogwire` adds two standard-library components. Reader buffers at
most one fixed 8,197-byte frame and validates its complete body before forwarding
any bytes. It accepts only the fixed startup, timeout pairs, BEGIN, B00, R00–R03
and ROLLBACK response sequence. Metadata names/order/type OIDs/text formats,
field counts, minimal signed integer ranges, booleans, allowlisted names/NULL,
row counts, completion tags and transaction-status bytes are bounded and checked.
Server error/notice/COPY/unknown messages, malformed/trailing bytes or incomplete
delivery cause a fixed sticky error; the rejected frame is not forwarded.

Transport wraps an already owned net.Conn, before driver background prefetch.
It caps all lifetime socket RX/TX bytes, refuses oversized writes without sending
a prefix, clamps deadline setters to the original live context deadline and
interrupts blocking I/O on cancellation. Close performs one underlying close and
joins all admitted I/O/deadline calls plus its cancellation handler. Concurrent
closers share the same result; an uncertain close is sticky and keeps the raw
connection reachable through the owning wrapper. The caller must retain that
owner on error. No timeout, retry or finalizer releases it automatically.

These components do not dial, send SQL or bind observed responses to outgoing
commands. Reader must be between the driver's background reader and decoder;
Transport must be beneath prefetch. Reader's Complete means the entire expected
response sequence was delivered, not driver/transaction/process/server cleanup.
The trusted caller serializes Reader operations and passes non-typed-nil inputs;
Transport is safe for the tested concurrent socket/close paths. Deadline, phase
and semantic checks must still be composed in the worker and parent adapter.
The existing role mapper separately rejects changed flags, NULL/unknown role
names, substituted sets, a fifth role and any denial row, even when structurally
valid. B00's nine true predicates are a later worker responsibility. This component
cannot create an artifact or authorize startup by itself.

The native query R01 selects `rolconnlimit` as int4, OID 23; R00 count(*) is
int8, OID 20. [PostgreSQL's view documentation](https://www.postgresql.org/docs/18/view-pg-roles.html)
and [REL_18_6 catalog source](https://github.com/postgres/postgres/blob/REL_18_6/src/include/catalog/pg_authid.h)
support the correction of the admitted contract's int8-only table. Query bytes,
semantic int64 values, 85-byte R01 bound and 1,005-byte artifact remain unchanged.
The previous design receipt retains its original assumption as historical evidence.

## Focused synthetic observations

Twelve named regression families cover independently encoded normal streams for
both peers, one-byte and larger fragmentation/coalescing, exact/one-over body,
frame, RX/TX and observed-row ceilings, truncation at every byte, malformed
field counts (including 65,535), lengths/metadata/scalars, int4 ranges, setup/
transaction/completion faults and canary redaction. Expected+1/NULL/changed flags
remain structurally distinguishable for later semantic rejection.

Transport cases cover partial acquisition, zero-progress reads, short writes,
deadline errors, earlier original deadlines, cancellation of an actual local
net.Pipe read, confirmed delayed in-flight/cancellation-handler exit, persistent
close failure after the test double's error is cleared, and 32 independent owners
with four concurrent closers each. These are portable synthetic sockets/process
substitutes; no native PostgreSQL backend or worker process is involved.

`FuzzResponseFrames` uses four synthetic seeds, fragmentation, bounded arbitrary
input and an independent standard-library binary field decoder. It requires
bounded unchanged prefixes, fixed sticky errors and only complete response
success. The focused 30-second run passed 1,318,159 executions with four workers;
no failure corpus was produced. The existing full-quality lane now includes this
sixteenth Core target. The prospective M2 checkpoint has nineteen targets across
Core/Conformance (at least 190 mutation minutes); historical eleven-target M1
receipts remain unchanged.

Component/race/vet/staticcheck/gosec checks pass. A first component/race attempt
failed because the test cleanup helper interpreted the later cleared fake close
error as a successful initial close. The fixture restoration was corrected;
production behavior and the sticky-error assertion were not weakened. Failed
logs are retained in the source-bound receipt. Repository foundation/link/lint/all 68 tooling regressions/secrets checks pass.
Exact-head PR CI results are recorded separately with the review candidate.

## Remaining acceptance

Selected synthetic BK03/04/06/08 subsets only. No pgx import/module, runnable
worker, parent pipe adapter, explicit connection factory, SQL execution,
administrator observer, actual process/server exit, peer/HBA/ident custody,
two-install defaults/visibility, native client/server RSS or full BK/RS/C/M result.
The qualified SQL/controller/inventory and previous receipts remain unchanged;
native baseline stays null. Builder Python/expat upkeep and #76 remain open before
VM reuse. Product persistence, full catalog/startup and broader release gates
remain open. AWS comparison and dedicated AMD64 performance remain deferred.
