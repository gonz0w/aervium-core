# M2 isolated private native identity ownership

Tracks [Core #167](https://github.com/gonz0w/aervium-core/issues/167) under
[complete identity custody #106](https://github.com/gonz0w/aervium-core/issues/106).
The [approved owner refinement](../milestones/M2-bootstrap-control-plane/live-identity-owner-v1.md)
admits this isolated stage under M2-ID-001/002/003/004 and M2-OPS-001/002.
It supplies no held configuration/key, target/lock/database or action authority.

Fixed private writer and migrator constructors accept a caller lifetime and
parsed configuration selecting the already admitted numeric IDs. Actual kernel
capture rejects root, taint and UID disagreement before acquiring sources or
launching helpers. Unsupported capture, invalid context/config and private role
also reject. The constructors bind the fixed five retained source chains, the
immutable complete inventory/policy, canonical initial credentials and the fixed
private executor. No supplied credentials, source handle/path, helper, guard or
observations can establish native admission. Production constructors use nil
fixture hooks. No selected account name, mutable plan or reusable token is exposed.

Before and after every one of the eighteen installed getent observations, the
owner revalidates held sources and freshly captures actual kernel credentials.
Policy and canonical groups must agree with the initial capture. A further
source/kernel barrier follows the complete sequence and full observation
comparison. Only then may lifetime completion admit the private owner. Retained
revalidation uses fresh source/kernel checks without repeating the helper inventory.
Copies share the existing serialization, caller cancellation and single cleanup
path. A canceled/failed construction returns no partial owner. Formatting and
errors are fixed and redacted; raw syscall errors, inventory and helper output
are not diagnostics.

Shutdown-required lifetimes now have a strong private process-lifetime root.
The retained release closure keeps the concrete source owner and executor alive,
including a failed unpublished owner and an unconfirmed child/reader. A failed
unpublished source constructor separately roots its private source state before
returning the existing fixed release classification. Native composition preserves
that classification as shutdown required. A late child exit, repeated/copied close
or garbage collection cannot remove the root, retry release or repair terminal
state. Fresh native admission rejects when any shutdown root exists; revalidation
also checks it. There is no production root reset, retry or resume API. Runtime
readiness/drain and controlled process shutdown still require later integration.

Cleanup takes the operation lock before source state; the state mutex is never
held across child wait, release or cancellation-hook completion. Root lookup
releases its mutex before source work. Root publication follows confirmed
operation completion and precedes terminal cleanup publication. The source code
never calls back into the owner. Existing primitive close attempts and fixed
helper caps/deadline/kill/reap semantics remain unchanged.

The [candidate receipt](M2-private-native-identity-owner-receipt-2026-10-11.json)
binds compiled sources and binary, host-selected race checks, disposable native
named tests, installed provenance and teardown. The final candidate passes 17 native owner named checks (16 credential-isolated
workers), 109 scheduler/source-retention named checks, and 380 host race checks.
All 144 installed getent children and two initially unconfirmed synthetic children
have final fixture-confirmed reaps. The worker restores original registries by
byte comparison, removes fixtures/binary/coverage/cache, stops/reaps QEMU, removes
its ephemeral SSH key and closes its loopback listener; baseline checksum stays
unchanged. Required source analysis and foundation/lint/68 regressions/redacted
secret checks pass. Host tests cannot qualify native execution. The native candidate uses actual non-root writer/migrator processes,
fixed public registries and installed getent in the dedicated account fixture;
only the uncertain-child case replaces the command with a private sleeping
fixture and blocked kill completion. That case still holds actual native sources
and kernel policy; its later confirmed fixture drain permits disposable teardown,
not production recovery. Production has no callback/command override API.

Focused native cases cover both roles' positive admission and retained
revalidation, root/group rejection, cancellation before source acquisition and
after the complete helper sequence, idle cancellation, copied terminal state,
source close failure and unconfirmed child cleanup. Source-constructor regressions
cover all retained close positions, partial acquisition and 100 cycles at FD limit
64, including strong root retention without returning a handle. Host race tests
cover the shared lifetime and root synchronization. Native child tests exit directly,
so the receipt does not claim child coverage aggregation or native race evidence.

This component's positive/selected terminal evidence does not finish #106's
complete source/helper/ancestor/content/owner/mode/ACL/FS/edge substitutions at
all construction/before/after/final/retained barriers, complete native credential
faults or composed native concurrency matrix. Earlier component receipts retain
their exact candidates, failures and skips; they do not automatically qualify
this composition. #106 remains open, with #107 blocked until it is accepted.
The [cancellation-barrier follow-up](M2-native-owner-cancellation.md) separately
qualifies cancellation at every admission and retained guard; other fault and
concurrency acceptance stays open and the original receipt remains historical.
The [source-edge follow-up](M2-native-owner-source-edges.md) separately covers
byte-identical replacements of all five fixed paths at construction and each
admission/retained guard, without claiming independent coverage of every predicate.
Held config/key, environment/target/session/database guards and first-slice #105
remain open. Parsed config is detached in this stage; a successful private owner
cannot authorize peer lookup or a durable command.

No public/operator entrypoint, listener, account/NSS installer, dependency,
workflow, persistent format or database operation changes. All registry changes
are external disposable fixtures restored before VM teardown. Root/base/account
changes still require stopped processes and fresh admission; cooperating-root
checks are not an atomic filesystem snapshot or protection against root compromise.
There is no new hard syscall deadline or performance/availability claim. Rollback
has no data migration but removes the new composition and retention safety.
AWS comparison and measured AMD64 performance remain deferred.

The [source metadata matrix](M2-native-owner-source-metadata.md), Core #173,
adds in-place UID/GID/mode rejection with unchanged inodes/bytes and confirmed
cleanup/terminal rejection after restoration; remaining #106 faults stay open.
The [source content matrix](M2-native-owner-source-content.md), Core #175,
adds same-inode/same-size final-byte faults with unchanged UID/GID/mode,
confirmed cleanup and terminal rejection after byte restoration. Writes also
change timestamps; independent predicate and other native fault gates stay open.
The [ancestor metadata matrix](M2-native-owner-ancestor-metadata.md), Core #177,
adds UID/GID/mode faults on all four held directories, with unchanged leaf
inodes/bytes and confirmed cleanup/terminal rejection after restoration.
Ancestor inode/edge, ACL/FS, construction and concurrency faults remain open.

The [native credential matrix](M2-native-owner-credentials.md), tracked in
[Core #179](https://github.com/gonz0w/aervium-core/issues/179), qualifies initial
UID/GID/group/root/taint rejection and both-role positives through the composed
owner. Later credential changes, helper failures and complete #106 acceptance
remain open; runtime triplet mismatches also carry actual taint.

The [zero-exit observation matrix](M2-native-owner-observations.md), tracked in
[Core #181](https://github.com/gonz0w/aervium-core/issues/181), adds stale/truncated
synthetic output rejection at all eighteen slots, with actual installed baseline
and prefix lookups, successful wrappers and native source/lifetime cleanup.
Full helper/concurrency and #106 acceptance remain open.

The [native helper execution matrix](M2-native-owner-execution.md), tracked in
[Core #183](https://github.com/gonz0w/aervium-core/issues/183), adds failed start,
nonzero exit, SIGKILL, stderr and both output-cap failures at every slot for both
roles. Actual native owner custody, installed prefixes and confirmed terminal
cleanup qualify this bounded outcome; uncertain process/reader/pipe cleanup and
active-child/deadline/concurrency completion acceptance remain open.

The [native Wait/pipe uncertainty matrix](M2-native-owner-wait-pipes.md), tracked in
[Core #185](https://github.com/gonz0w/aervium-core/issues/185), adds missing Wait
state and zero/nonzero-exit inherited pipes at every slot for both roles.
Shutdown errors, terminal copies, zero source-release calls and held FD identities
persist after fixture process absence and discarded-owner GC until worker exit.
Other process/reader faults and active-child/deadline/concurrency/runtime acceptance
remain open; this does not close full #106/#107/#105.
