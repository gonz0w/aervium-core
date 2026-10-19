# M2 owned negative fixture and parent failure correction

Source-only proposal under [Core #302](https://github.com/gonz0w/aervium-core/issues/302),
parent [#110](https://github.com/gonz0w/aervium-core/issues/110). Requirements
M2-STATE-002, M2-UPGRADE-002, M2-OPS-002, M2-BUDGET-001. Authority and changed
construction are explicit in the [measurement plan](../milestones/M2-bootstrap-control-plane/native-fd-measurement-plan-v1.md)
and [Test Design](../milestones/M2-bootstrap-control-plane/catalog-fd-measurement-test-design-v1.md).
No production code, installed profile, credential/network policy, deployment,
resource/deadline extension, kqueuex syscall or native retry is introduced.

## Retained failure

Exact source `045962a441f10c759aa34638242cc9905a3da2b4`, tree
`0fd67aeeebe51499f1af73e5fe948335ab3ac2f3` (same tree as canonical #301
`692f31fe94bca53603102c063f4ed5ae886634e0`) produced the failed observation.
The receipt SHA-256 is
`197f448c90d95ddcada269146a38203ff26b436cd8cc4b40ce14641d961b234d`;
062.stdout SHA-256 is
`9b9e2413cde54989181fc2e421280232daaca38770e31831520c468c29204141`.
The measurement test lasted 0.19s; EXTRA_REJECT failed at 0.02s with the generic
parent cleanup error. No inner operation/errno was retained. All 113 pinned
source inputs and two retained build records match, with binary SHA-256
`b34203bde65f0b8615c84f3987e577600ecbea6c6537ac7ebbefbc9455e1f3b7`.
Outer joins and unchanged source/baseline were recorded and independently checked;
they do not recover the inner failure or establish catalog admission. Original
failed files, historical pins and prior source worktrees remain unchanged.

## Correction and evidence boundary

Ordinary FreeBSD kqueue is not copied by fork in the retained reviewed kernel
source. The old parent-created ExtraFiles fixture therefore assumed unsupported
inheritance. Start/EBADF remains an inference, not an observed root cause or
running-kernel source attestation. Separately, deferred close unconditionally
overrode a named error result and could erase a classified child diagnostic.

The separate pipe control still actually inherits fd3. The queue control starts
stdio-only and creates/holds/marks its deliberate queue inside the child after
runtime initialization. Its actual syscall result supplies the owned fd; the
negative predicate removes exactly one matching fd/type row and demands the
complete unchanged positive layout. No returned table number grants authority.
First parent failure, subsequent fixed operation/cleanup classes and a closed
child code are retained without raw output/errors, fd/PID values or private data.
Every cleanup uncertainty remains failed. Portable fault seams are per call;
the native wrapper fixes literal real operations and accepts no override.

Portable source checks and FreeBSD compilation qualify only this source proposal.
The historical failed pin remains in the original worktree and immutable Git
history; it is incompatible with this changed source. The
[new build receipt](M2-native-fd-owned-negative-candidate-2026-10-18.json) and
[fixed pin overlay](../milestones/M2-bootstrap-control-plane/native-fd-measurement-candidate-v1.json)
bind signed/DCO source `212b0bfe2054b057258a1c122cda81be2ccf1cd3`, tree
`2abd41058560aa2e16306df6aab31b2ca59bd658`, and all 113 selected source inputs.
Two exclusive fresh-cache offline builds produce identical 9,352,104-byte
FreeBSD/amd64 binaries, SHA-256
`6897053d5f56843ff98638aac685cba2da8b08210ce85d9055c1230a87be683f`.
Both complete candidate records match. Each build authenticates all 15,657
Go 1.27.2 compiler/archive files before and after, matches signed Git archive
bytes and generated test-main bytes, disables CGO and external module fetching,
and retains the unchanged fixed build and guest profiles. Target binaries were
never executed. Both owned process groups completed and were cleaned up.

Build attempt 1 stopped before compilation: placing the exclusive output inside
the checkout caused the existing source inventory to classify its generated
test-main cache file as repository source, and Git archive refused that untracked
member. Its failed log, partial cache and cleanup receipt remain unchanged and
do not qualify. Attempts 2 and 3 use fresh output directories outside the source
checkout; no builder, source, policy or acceptance predicate changed for this
environment correction. Only these two successful builds supply reproduction
evidence. All outputs and logs remain available for exact review.

All six corrected native cases remain **NOT_RUN**; native_executed=false,
native_result=null and installed_tool_admission=null. No new native attempt is
authorized. Exact source/pin/evidence review and merge, fresh same-lease upkeep,
and a separate explicit one-attempt decision still precede native execution.
Full installed FD/entry/loader/SSH/account/server/schema/catalog/runtime/resource,
M1 release, AWS comparison and dedicated native AMD64 performance gates remain
separate; deferred work remains deferred.
