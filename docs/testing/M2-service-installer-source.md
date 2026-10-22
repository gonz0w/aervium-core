# Sustained custody and original-root installer source validation

Base: signed reviewed `78a507f47b262a11077c5a93e407127a555f18c7`.
The [approved source amendment](../milestones/M2-bootstrap-control-plane/service-installer-source-v1.md)
and [worker validation](M2-service-worker-source.md) define the scope.

The inspected pure selections exercise one original service phase/context across
more than64 distinct joined epochs, strict next/matching identifiers, request and
parent bounds, terminal expired/replayed/wide/overlapping transitions, no active
operation-to-shutdown renewal, one positive shutdown, the fixed private material
operation, missing acknowledgements and request cancellation. Initial combined
pure execution exposed a test-only synthetic shutdown marker left by the new
failure test; cleanup now removes only that test's own synthetic pointer. No
historical containment roots or evidence were reset.

Root identity checks use fixed literal registry/libc observations and pure helper
seams, without executing helpers or capturing real credentials. They cover all18
lookup slots, full source/root/config agreement, no partial metadata, snapshot
before callbacks, terminal retained changes and uncertain-helper source retention.
The publisher uses one fixed six-step algorithm shared by its native source and
pure fake I/O tests: metadata/ACL before bytes, complete write, file fsync, single
close, parent fsync, retained read-only reopen/check. Each failure, missing both-
leaf preflight, guard/cancellation, duplicate phase and unknown close refuses.
These tests do not create real key/profile files or generate/use credentials.

Independent source review found a parent integration error: checking native
sources after entering idle would reject because idle has no operation deadline.
Both retained source checks now complete under the original captured transition
bound before idle. After idle, only no-prefetch and pipe/diagnostic deadline
clearing occur, still checked against that captured bound. Native transition I/O
also uses the common parent's exact captured deadline rather than recapturing a
later five-second interval. Both corrections were independently reviewed.

Validation commands are recorded with their actual results in the local batch
receipt. Source quality consists of `sh tools/go-checks.sh`: host and FreeBSD
build/vet/staticcheck/govulncheck/gosec, without fixture execution. Foundation,
link/lint and secret checks run separately. Focused pure race selections cover
shared phases, custody, worker routing and phase-aware controller bounds.
FreeBSD test executables are compiled only and never run.

The [protocol5 worker build manifest](M2-sustained-worker-source-build-2026-10-22.json)
binds its source inputs, authenticated isolated Go1.27.3 toolchain and parent-only
binary pin. The artifact is built only, never installed or executed; earlier
protocol4 manifests and reviewed checkpoints remain intact.

No actual native collection, root helper, database/worker child, crypto/key/cert
operation, profile publication, security-setting change or deployment ran.
Compiled native catalog activation remains false. The original-root fresh
material/Seal/SQL producer and committed profile caller, durable API/command
composition, full positive admitted-certificate path and genuine native
provision/start/restart/SDK/Console/browser acceptance remain open. The consumed
C0 ephemeral demonstration is not rerun and proves no durability. Historical
Conformance retirement uncertainty holds aggregate fixtures, CI/publication and
PR/merge workflows; focused source checks do not waive a required gate.
