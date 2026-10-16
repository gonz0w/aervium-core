# M2 private child descriptor custody and admission bootstrap

Delivery for [Core #283](https://github.com/gonz0w/aervium-core/issues/283) and
[Core #284](https://github.com/gonz0w/aervium-core/issues/284), under schema gate
[Core #110](https://github.com/gonz0w/aervium-core/issues/110). Requirements
M2-STATE-002, M2-UPGRADE-002, M2-OPS-002 and M2-BUDGET-001; authoritative
[LC07–09 contract](../milestones/M2-bootstrap-control-plane/catalog-installed-fixture-custody-v1.md),
[LC Test Design](../milestones/M2-bootstrap-control-plane/catalog-installed-fixture-custody-test-design-v1.md)
and [FC protocol](../milestones/M2-bootstrap-control-plane/catalog-role-fixture-control-v1.md).
The prerequisite root six-case qualification is merged in Core PR #282,
canonical `ecb03088398cd72fe9d65867e9febe4907d3095c`.

## Result and custody

Children receive only their peer and the original absolute deadline in argv;
fresh root fixture/attempt identifiers arrive in the first authenticated packet.
The earlier Owner composition required those identifiers before reading anything.
The private bootstrap now reads and charges that first record once, learns only
the fresh identifiers, and compares the independently expected peer/target and
root identity. It constructs the Owner phase machine at that accepted transition
without resetting endpoint counts/bytes or reading another admit. Each direction
still uses seven packets for successful collection and keeps the eight-packet,
8192-byte lifetime and 1024-byte record caps. Only one Owner factory can start.
The observer accepts its eight-key admit plus clean EOF before its one callback;
its workload PID comes from the root packet and it sends no bridge response.

The inherited descriptor lifetime registers strong state before adoption. The
FreeBSD/amd64 adapter adopts fixed fd 3 once per process, marks CLOEXEC before
wrapping, and checks socket file type, unnamed local/peer addresses, SEQPACKET,
nonblocking, CLOEXEC and persistent credentials. `net.FileConn` creates a distinct
owned duplicate. The original closes exactly once through the cached close
record; the duplicate remains owned by its packet endpoint. Descriptor checks
repeat before duplication, after original close and through the retained guard.
Only the two named post-endpoint-close stages join its cached successful close
instead of inspecting a closed/reusable FD; earlier stages reject a closed route.
Failed partial acquisitions and surprising returned connections remain retained
for actual close. An initiated adoption/duplicate without a retained handle, or
an unsuccessful close, keeps uncertainty rooted; no retry assumes it was clean.
Unsupported platforms refuse without adopting a descriptor.

Copies share state. Cancellation wakes packet I/O and permanently fails the
entry. Final close joins actual pending adoption/inspection/wrap, first-record
read, guard, worker factory, observer callback, endpoint and timer callbacks.
A delayed nil, discarded reference or GC cannot substitute for those returns.
The bootstrap retains failed state, and a successfully finished Owner/observer
releases only after its final join. Tightened serialized deadlines preserve the
original wall/monotonic correspondence and cannot renew the original <=5 seconds.
A separate retained tightened watch survives protocol/endpoint completion until
final bootstrap close; late final cleanup fails even after local protocol success.
Inherited final close also checks the caller context and the endpoint's retained
shortest deadline after all joins, rather than canceling its watch and assuming
that cleanup finished in time.

## Verification and evidence boundary

Host tests use independent JSON producers, synthetic FreeBSD credential bytes
and independent in-memory record transports. Combined inherited-lifetime/Owner
and observer tests exercise the final closed-route guard ordering. One integration starts and joins a
real host framed-worker subprocess, completes the existing seven-message Owner
handshake, and compares the independent role golden and digest. Additional cases
exercise observer ordering/EOF, exact peer/target/identity/grammar/sequence/PID/
time bounds, missing/duplicate/trailing/extra input, descriptor faults, partial
acquisition, close uncertainty, canceled reads, copied handles and pending
adoption/wrap/original close/guard/factory/observer through cancellation and GC.
A regression waits for a shorter admitted deadline after successful observer
completion and verifies that final bootstrap close still fails and retains state.

Focused race tests and the full catalogprocess race lane cover these scheduling
properties. Repository foundation checks and host/FreeBSD source analysis cover
the changed sources. A FreeBSD/amd64 test binary is cross-compiled, unexecuted;
required conservative CI supplies the full Go quality/fuzz/target-build lanes.
PR check results identify the exact signed candidate. Development checks caught
an initially noncanonical test producer missing its required LF and an assertion
that compared two independently sampled monotonic origins instead of the exact
serialized deadline; corrected independent producers and wall-value assertions
retain the protocol's original monotonic bound.

These private interfaces and host callbacks establish no installed source,
launching-parent, kernel saved-ID/taint/group, executable or target authority.
There is **no installed caller or executable** in this batch. The adapter is
source/cross-build evidence, not a native fd-3/inheritance qualification. The
older root-only receipt does not qualify this new source or any child path.
The frozen worker, its queries/modules/build, B00 and R00–03 remain unchanged.

## Remaining admission

Next work must supply the concrete child entry/parent/source/kernel/FD profile,
root source/bundle/seed/target and foreground PostgreSQL constructor/library/
socket custody, and installed controller/Owner/observer commands before full
collection. Independently reviewed exact signed source/build/module/license/
binary/profile/measurement plan must precede any new guest execution. No new
candidate is pinned or dispatched by this PR. Two fresh installations with
different actual OIDs, real observer SQL/driver/OS absence, helper stdio/Wait,
root teardown and independent host/SSH/key/VM joins remain required by the full
LC/FC/PO/BK/RS/C/M matrix. Runtime, browser, performance and release gates
#76/#104/#105/#106/#110 remain open. AWS comparison and dedicated AMD64 performance
remain deferred. No dependency, workflow, service or live-system change.
