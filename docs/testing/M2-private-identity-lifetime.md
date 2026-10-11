# M2 private identity lifetime scheduling

Tracks [Core #165](https://github.com/gonz0w/aervium-core/issues/165) under
[live identity custody #106](https://github.com/gonz0w/aervium-core/issues/106).
The [approved owner refinement](../milestones/M2-bootstrap-control-plane/live-identity-owner-v1.md)
admits private state/concurrency fixtures for scoped M2-ID-004 and M2-OPS-001/002.
This component establishes scheduling and cleanup order; actual native owner
admission remains open.

One private shared state serializes construction/revalidation operations. Copies
share Constructing, Live, Invalidating, Closed and Shutdown-required phases.
Overlap rejects without canceling the current operation. Completion checks the
terminal state and original caller lifetime at its linearization point; an
earlier close/cancel rejects success. No account name, validity token, source
handle, executor or exported admission API is returned.

Construction installs a hook on the original caller context before native
resources may be acquired. The shorter helper work deadline does not become the
successful lifetime's deadline. Cancellation marks terminal state and interrupts
pending work before cleanup waits for the active operation, including when no
caller makes another method call. Close stops the hook or waits for its running
callback. Neither the state mutex nor the operation lock is held while waiting
for hook completion. The single cleanup path releases after confirmed operation
completion and caches its result across repeated/copied/concurrent closes.

Private composition must classify unconfirmed helper/source cleanup as shutdown
required. That state suppresses the release callback even after a late child
exit; a release error is also sticky. Callback retention is not process-wide
resource retention: the future native constructor/runtime must retain the
terminal owner and any failed unpublished resources until controlled process
shutdown. The original scheduling-only candidate provides neither that retention root nor
a native constructor. The [later isolated composition](M2-private-native-identity-owner.md)
adds both, with separately scoped evidence and still-open broader acceptance. Its private releaser must not reenter the lifetime; it may close
only resources acquired under the serialized operation. There is no external
callback or caller-provided identity proof.

The [host receipt](M2-private-identity-lifetime-host-receipt-2026-10-11.json)
binds the exact changed sources, selected named tests and toolchain. Controlled
barriers cover close/cancel before completion, idle cancellation, a running
cancellation hook, copied overlap, sticky cleanup failures and 100 cycles of
eight concurrent cancellation/close calls. Real synthetic fixture children prove
all eighteen successful observations leave the original lifetime active, close
kills/reaps a started child before release, and blocked kill completion causes
sticky shutdown without invoking release. The final fixture later drains/reaps
its child without repairing the terminal state. Readiness-file and kill barriers
exist only in tests; installed helper paths/environment are unchanged.

Focused coverage is limited to the new scheduling file. Host race checks select
`keycustody` and `localidentity` on Darwin/arm64; fixture child exit bypasses Go's
race shutdown delay, so race evidence applies to the parent scheduling/engine,
not the child itself. Required Go analysis additionally selects FreeBSD-only
code; cross-build/analysis cannot qualify native execution. Foundation checks and
required PR CI cover repository and existing public/operator regressions. No
public/operator call site changes in this private component.

The initial local vet attempt identified a missing test cancellation safeguard;
it was corrected before final validation. A subsequent vulnerability scan could
not resolve the public vulnerability database from the restricted environment;
the required analysis was rerun with network access. Neither failed attempt is
counted as passing evidence. Historical source/helper receipts retain their own
exact candidates and limitations; this host receipt does not refresh them.

Native writer/migrator construction, actual capture/held sources/installed
getent barriers and failed unpublished resource retention remain under #106.
Held configuration/key integration #107 and target/lock/database/runtime and
first-slice acceptance #105 remain open. No persisted format, credential override,
product listener, dependency, workflow, live account/NSS mutation or database
operation changes. Rollback removes the unused private component without data
migration. AWS comparison and measured AMD64 performance remain deferred.
