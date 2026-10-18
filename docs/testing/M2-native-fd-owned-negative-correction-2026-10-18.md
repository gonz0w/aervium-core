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

Portable source checks and FreeBSD compilation, when recorded, qualify only this
source proposal. The unchanged historical pin is incompatible with changed source;
a new signed candidate and two reproducible fresh-cache builds are still needed.
No new native attempt is authorized. A later exact one-attempt decision must
review concrete source/tree/toolchain/binary/pin/commands and cleanup boundaries.
Full installed FD/entry/loader/SSH/account/server/schema/catalog/runtime/resource,
M1 release, AWS comparison and dedicated native AMD64 performance gates remain
separate; deferred work remains deferred.
