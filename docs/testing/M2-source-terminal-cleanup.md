# M2 identity-source terminal cleanup

Tracks [Core #163](https://github.com/gonz0w/aervium-core/issues/163), a prerequisite
under [live identity custody #106](https://github.com/gonz0w/aervium-core/issues/106).
The [approved owner refinement](../milestones/M2-bootstrap-control-plane/live-identity-owner-v1.md)
requires sticky release failures and confirmed construction cleanup under scoped
M2-ID-004 and M2-OPS-002. This component corrects the retained source handle;
it does not implement the private live owner.

The earlier source handle attempted every close but returned nil on subsequent
closes, even after a failed release. It also collapsed failed unpublished
constructor cleanup into ordinary input rejection. Automatic invalidation
discarded its release outcome. That could let composition claim successful
cleanup after a failure.

Shared private state now caches the first release outcome. All applicable leaf
and ancestor releases are still attempted once. Repeated/copied/concurrent
`Close` preserves `ErrIdentitySources` after failure and touches no descriptor,
including a descriptor later reused by another owner. Source results remain
suppressed after invalidation; `Close` exposes the cached cleanup outcome.
Successful repeated close remains nil. Failed unpublished constructor cleanup
returns a distinct fixed private error, `identity source custody release
unconfirmed`, with no handle. The eventual private owner must propagate that
outcome as shutdown required. No raw syscall error, path, inventory or digest
is included in diagnostics.

Native tests use real closed leaf/ancestor descriptors, not a replacement
closer. The existing private fixture barrier gains private state access for
construction faults; production passes nil and has no path/state override.
The tests avoid FD allocation between fault injection and first release, then
place an unrelated live directory descriptor at the failed slot. Eight concurrent
copied closes, later original closes and rejected accessors must leave it live.
Each close position is tested through explicit close, automatic revalidation
and unpublished construction. Separate partial-construction cases cover failure
before each source, including the first ancestor-only lifetime. Inventory/digest invalidation and 100 failed
constructor cycles at FD limit 64 are also covered. Existing clean lifecycle,
metadata/edge/ACL/FS substitution, numeric reader and byte-bound cases remain
in the focused native profile.

The [candidate native receipt](M2-source-terminal-cleanup-native-receipt-2026-10-11.json)
binds compiled sources, the transferred binary, named passes/skips, installed
ABI/kernel/package provenance and VM teardown. Go-selected host analysis and
cross-builds cannot establish native descriptor behavior. The normal native
CGO-disabled test binary has no Go race instrumentation; host race coverage
remains scoped to host-selected files.

At the final candidate, 14 selected compiled tests produce 202 named ZFS passes,
197 named UFS passes (including two ACL-enabled rejection runs) and two tmpfs/
nullfs rejection passes. Explicit skips are the root invocation of the reader
child, the rejection-only test in supported profiles, and ZFS-only ACL mutation
cases on UFS. Actual numeric reader children execute separately. The registry
file has 148/156 selected statements covered (94.9%); other custody components
are outside this refresh. Source/binary rebuild and guest transfer match, installed
kernel/header/ABI/package observations remain identical before/after, and both
VM attempts finish with children/fixtures/keys removed, QEMU reaped, loopback
ports closed and the original baseline checksum unchanged.

The earlier attempt passed the new close-failure cases but failed existing
concurrent fresh validation in the UFS clean-lifetime test. Its transfer digest,
failed job and teardown remain in the receipt; that run is not qualification.
The fixture now synchronizes its shared root after removal before the next
retained admission, consistent with the historical delayed UFS fixture metadata
problem. Production metadata checks are unchanged. The final candidate also
includes the first-source ancestor-only partial-construction regression, added
after the earlier binary transfer; only the final receipt qualifies that case.

The [original receipt](M2-registry-custody-native-receipt-2026-10-10.json) retains
its exact historical sources, failed fixture attempts and limitations. Its
repeat-close assertion explicitly expected nil after failure, so it does not
establish the corrected behavior. Installed helper, key/config and earlier
milestone receipts retain their own candidates; this source-only profile does
not refresh those components.

No source repair/reload, new public authority, product call site, dependency,
workflow, installed account/NSS change, listener, lock or database action is
added. This is a cooperating-root descriptor lifetime, without an atomic
filesystem snapshot, hard syscall deadline or host compromise claim. Complete
owner construction/cancellation/child cleanup remains under #106; held config/key
integration #107 and first-slice acceptance #105 remain open. AWS and dedicated
AMD64 measured performance remain deferred. Rollback changes no persisted data
or runtime deployment, but restores the earlier false repeat-close success.
