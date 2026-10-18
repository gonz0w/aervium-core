# M2 authenticated child observer and isolated driver composition

[Core #290](https://github.com/gonz0w/aervium-core/issues/290), parent
[schema gate #110](https://github.com/gonz0w/aervium-core/issues/110).
Base: merged Core PR #288 at signed canonical
`0c692e5b86eda72b45ebbef23dedfe3cab9bf8a2`; reviewed head
`1ede3c091774f3d3439937b090e79aa365c71498`, required CI 38924702881 PASS.
Requirements M2-STATE-002, M2-UPGRADE-002, M2-OPS-002, M2-BUDGET-001;
[LC08–12 contract](../milestones/M2-bootstrap-control-plane/catalog-installed-fixture-custody-v1.md),
[LC Test Design](../milestones/M2-bootstrap-control-plane/catalog-installed-fixture-custody-test-design-v1.md),
[one-shot observer FC contract](../milestones/M2-bootstrap-control-plane/catalog-role-fixture-control-v1.md)
and approved PRD/EDD/TDD remain authoritative.
[Source/build receipt](M2-catalog-child-observer-2026-10-16.json).

## Joined observer lifetime

The private observer composition registers a strong root before admission/dial/
driver callbacks. The existing child source/kernel/parent/fd3 checks authenticate
one root admit and require its clean EOF before any dial. Only its bound positive
int32 workload PID selects the fixed absence query; no caller PID, process lookup,
retry or replacement connection is introduced. The root controller's existing
four-opening reservation remains separate from this child's single dial attempt.

The lifetime owns the actual returned connection, including partial acquisitions,
the driver's output producer, child custody and cancellation/deadline watches.
A wrapper records exactly one actual underlying Close return. Driver cleanup is
an independent predicate: a driver that returns nil without closing cannot gain
success merely because outer cleanup subsequently closes the socket. The fixed
isolated driver already requires rollback/Ready I, sticky transport closure and
actual pgx CleanupDone before its closed frame and successful return.

The output writer reuses the distinct observer canonical parser: ready with its
backend PID, absent with false, then closed; <=512 bytes each, <=1536 lifetime,
exactly three frames. Its bounded local buffer and parser remain private. Source/
kernel/parent/descriptor guards bracket dial, driver and output; actual pending
output writes/guards join before producer completion. Errors and malformed/extra/
partial frames suppress the result. This local logical producer completion is
**not actual installed stdout EOF or process Wait**.

The first root admission can tighten the original <=5-second wall. An independent
retained watch survives the temporary callback context's normal cancellation and
stays active through final child/source close. Active caller cancellation also
propagates while callbacks are pending. These watches never renew time. Actual
dial/driver/connection-close/output/source-close/watch callbacks stay rooted
through cancellation, copies and GC; late nil cannot restore success. Only after
driver/connection/output, packet/child/source and all watch joins can a detached
local frame result return. Failed attempts remain rooted and cannot retry.

## Real isolated driver integration

The product module still imports no pgx. The existing separate qualification
module adds a private adapter that fixes `roleobserver.Observe` internally and
uses an explicit host dial seam. It preserves the original fixed Unix database/
role configuration, sole pg_stat_activity query, no pool/retry/cancel connection,
and pre-decode RX4096/TX2048/body1024/frame64 budgets. The driver sources, locks,
external module/archive/license graph and notice digest are unchanged. The worker
builder, copied inputs, B00/R00–03 and frozen FreeBSD/amd64 worker authority remain
unchanged: 14,323,979 bytes, SHA-256
`c47d209f1d8f1ba9e21348a7b3db9caed0f26fea6e0ea08163d9d537007fb603`.

The observer builder's explicit copied-source inventory now includes child and
transitive Core components, test helpers and their independent synthetic vectors.
Its effective **Core import inventory expands**; four runtime external modules,
fifteen selected external modules and the existing notices remain unchanged. The
receipt binds every copied input, builder, graph and notices. It builds the
existing observer archives (preserving their filenames), new composed-library
archives for host and FreeBSD/amd64/arm64, and one trimpath FreeBSD/amd64 test
binary. All BSD artifacts are **unexecuted**. No installed executable is built.

## Evidence and remaining admission

Focused race tests cover both peers, authenticated admit/EOF before dial, exact
independent frame literals, no retry, missing driver Close, partial/nil dial,
malformed/overflow output, source substitution, ambient configuration, and
connection/driver/source cleanup errors. Actual pending dial, driver, output
guard, connection close and final source close stay held through cancellation/GC.
An earlier admission wall expires while the outer caller remains live; final
source-close nil must not publish. Normal final source close must publish only
after its actual return. Result/custody/connection formatting is redacted.

The real pgx adapter is exercised for runtime and migrator against the existing
independently encoded fake PostgreSQL server. It checks the exact query, startup/
setup/result/rollback/termination exchange and actual socket/driver close. Backend
present, raw-close/source-close/ambient-env failures and pending real-driver
cleanup suppress all local frames. The server/SQL/HBA/kernel/source/parent/packet
records are synthetic; net.Pipe does not qualify a native socket or real SQL.

Foundation, focused race, host/FreeBSD static/security/vulnerability checks,
isolated ordinary/race driver integration and unexecuted BSD builds accompany
this batch. Required conservative full CI binds the final signed PR head. An
initial isolated build lacked the internal durableconfig source dependency; its
explicit inventory was corrected without a module or analyzer waiver. Earlier
failed/skipped/history retains its own candidate scope.

No fixed native dial/socket-namespace/FD/stdio constructor, installed three-tool
entrypoint, new native execution, server/backend-to-OS linkage or root ESRCH proof
is delivered. Those source/kernel/profile/binary authorities and same-VM PG/server/
SSH/key/host supervision still precede new guest execution. Then full two-install/
different-OID LC/FC/PO/BK/RS/C/M/resource/catalog/runtime/operator/public/browser/
release acceptance remains. No full LC row or broader #76/#104/#105/#106/#110 gate
closes. The isolated driver/module boundary warrants this separate review batch;
it does not admit the future installed socket/entry boundary. AWS comparison and
dedicated AMD64 performance remain deferred. No new runtime dependency, workflow,
installed service, deployment or live-system change.

## Subsequent fixed native provider composition

[Core #292](https://github.com/gonz0w/aervium-core/issues/292) adds the
[fixed socket/namespace source and transport component](M2-catalog-observer-native-socket.md)
and private isolated native driver composition. It preserves this historical
host-result boundary: cached listen credentials and unexecuted sources/archives
supply no actual native socket/SQL/FD/stdio/process/OS or full acceptance.
