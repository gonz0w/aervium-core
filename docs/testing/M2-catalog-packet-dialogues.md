# M2 packet-backed root and Owner dialogue

Private protocol integration under [Core #257](https://github.com/gonz0w/aervium-core/issues/257),
parent schema gate #110. Requirements M2-STATE-002, M2-UPGRADE-002, M2-OPS-002,
M2-BUDGET-001; admitted FC/PO/BK and
[LC contract](../milestones/M2-bootstrap-control-plane/catalog-installed-fixture-custody-v1.md)
and [Test Design](../milestones/M2-bootstrap-control-plane/catalog-installed-fixture-custody-test-design-v1.md).
Prerequisite Core #256 merged at `c7bebbb44e4689057d4124c1df862bd8b33d2fb5`,
full required CI 38652702205 PASS; subscription-dependent dependency review SKIPPED.
[Dated receipt](M2-catalog-packet-dialogues-2026-10-14.json).

## Two independent sides

Each side owns a distinct packet endpoint and phase machine. Send validates its
local transition before bounded packet I/O; receive validates kernel-shaped
ancillary metadata through the endpoint before the independent remote transition.
Binding, exact identities/groups, canonical grammar, sequence, target, commands,
PID and phases cannot be replaced by a shared success boolean. Seven packets each
way, 1024 bytes/packet, eight packets/8192 lifetime bytes remain unchanged. A
best-effort fixed terminal failed packet uses only observation/query/cleanup;
closed/expired/invalid routes close without a diagnostic fallback. Reservations
and failures never roll back or renew.

Dialogue state is strongly registered before guards/protocol/worker factory
entry. Copies share state. Original <=5-second contexts precede acquisitions;
permits and acknowledgements tighten the same monotonic/wall correspondence.
Retained shorter watches survive operation return/cancellation. Concurrent wire
operations fail; pending guard, factory, transport, observer, close and watch
callbacks must actually return before finish. A late nil cannot revive failure.
Failed dialogues remain rooted; there is no production reset/retry API.
Callers must finish every returned partial dialogue/Owner, including root errors.

## Worker Owner and root sequence

The private Owner starts a framed worker only after authenticated root admit and
source guards. It binds the independently validated ready PID, requests each
0/1/2/3/C permit, receives its exact acknowledgement, then writes worker stdin.
The test's deliberately delayed acknowledgement confirms no speculative command.
Finish validates the caller PID/graceful condition, joins the actual worker,
revalidates source/kernel seams, sends joined, shuts down its write half, waits
for observed plus clean root EOF, joins the endpoint/watch and final guards.
Session Close and original role validation remain independent requirements.

Root receives opened and five permits in order. After joined **and** Owner EOF,
it invokes a retained observer callback under the latest original bound. That
callback must independently reserve its opening, own/validate/join observer
process/stdio/bridge/driver/source/kernel obligations and establish OS ESRCH.
Its nil return in these tests is explicitly synthetic scheduling evidence.
Only then does root send observed, shut down and join its local dialogue. This
local predicate does not join the Owner helper's own root-owned stdout/Wait or
prove server/descendant/target/VM teardown.

Integration also tightens the older shared client: a Wait callback's success
boolean cannot replace an actual non-nil ProcessState. A real host child is
Waited, then its ProcessState is deliberately erased by the test seam; no joined,
observer or role artifact passes. Worker source/module/query/build inputs and
frozen binary authority stay unchanged. The observer builder copies this shared
client, so its isolated library/host-driver verification is refreshed. Historical
receipts still identify their original exact copied sources; no older result is
silently applied to this correction.

## Distinct observer admission

Root sends one exact canonical admit containing fixture/attempt/peer/target,
positive int32 worker backend PID and bounded deadline, then clean write-half EOF.
Observer accepts only its captured root-profile endpoint, independently compared
bindings and canonical exact keys; EOF must precede any opening. The PID comes
from this authenticated root packet, with no caller-PID or process reconstruction
input. Returned metadata alone is no root/parent/server authority. The observer
sends no bridge response; its separate stdout/SQL/driver/OS-absence rules remain.
Malformed/stale/extra/renewed/missing-EOF admission and invalid sends fail permanently.
Caller holds source/profile guards and the same context/endpoint through cleanup.

## Evidence and remaining acceptance

Sixteen new targeted families use independent JSON/credential producers and
separate in-memory record transports. Real host test children exercise worker
commands/EOF/Wait/stdio; packet credentials and source/kernel/target/observer
callbacks remain synthetic. Tests cover source/transport/phase/command failures,
worker stderr/exit/missing Wait state, observer and close failures, delayed Wait/
Owner EOF/acknowledgement, shortened deadlines, held factories/guards/close/
observer callbacks through cancellation/GC, copied handles, concurrency, fixed
terminal redaction and independent observer admission vectors. The first test
run failed because its assertion expected a live phase machine after successful
teardown canceled the context; exact source/log and corrected durable phase/
half/count checks are retained. Cross artifacts are unexecuted.

No installed controller/Owner/observer caller or child source/kernel/saved-ID/
taint/launching-parent/SCM/FD/entry profile is admitted. Opening-slot reservation,
two sequential peers, real observer output/driver/OS absence, root helper stdio,
PostgreSQL executable/library/constructor/server/socket/target and same-VM SSH/
key/VM custody still require full composition. Separately reviewed exact source/
build/binary/profile/measurement harness precedes any new guest execution. Two
fresh installations/different actual OIDs and complete LC/FC/PO/BK/RS/C/M,
durable-runtime/startup/operator/public/browser/performance/release gates remain
open. No new dependency, workflow, service or live-system/native execution.
AWS comparison and dedicated AMD64 performance remain deferred.
