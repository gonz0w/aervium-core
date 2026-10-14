# M2 root catalog process launch and fd handoff

Security batch [Core #255](https://github.com/gonz0w/aervium-core/issues/255),
schema parent #110. M2-STATE-002, M2-UPGRADE-002, M2-OPS-002, M2-BUDGET-001;
admitted [LC contract](../milestones/M2-bootstrap-control-plane/catalog-installed-fixture-custody-v1.md),
[Test Design](../milestones/M2-bootstrap-control-plane/catalog-installed-fixture-custody-test-design-v1.md),
FC/PO/BK profiles. Prerequisite Core #254 merged at
`0195a0408f14d2c654c4363b998c4a51e43f5957`, with full required CI PASS;
subscription-dependent dependency review SKIPPED. [Dated receipt](M2-catalog-root-processes-2026-10-14.json).

## Process and route boundary

Private root supervision is separate from the frozen worker's existing launcher;
its no-ExtraFiles/no-SysProcAttr rules and copied build inputs remain unchanged.
Register shared state before source/route/command/pipe/Start acquisition; retain
original helper <=5-second or server <=30-second contexts. Capture actual returned
process handles. No frame PID, FindProcess, PID file, shell/daemon/rc or signal to a process group creates ownership. A three-process resource cap permits server
plus held Owner/observer; it grants no extra database opening or retry.

Check command structure/source/fixed specification before Start and source again
after Start. Native Owner/observer paths are literal; argv is exact peer and
original positive Unix-ns deadline, Env has only the three admitted entries, Dir
is `/`, credentials set complete seed UID/GID/groups, and ExtraFiles is only one
fresh packet original at fd 3. Hold it through Start outcome, then close the parent
copy on success/failure/skipped Start. Bind the parent wrapper to the actual
returned process PID. Original, FileConn duplicate, child copy and process/EOF/
Wait obligations differ. The private factory requires sealed actual native source
records and real root capture, but provides **no installed caller or native
binary/profile/parent/fixture admission**. Exact source/build/binary/harness/profile
review still precedes any new guest execution. Child source/kernel/saved IDs/taint/
parent/fd-3/ABI/CLOEXEC-before-worker measurements remain absent.

## Output and independent cleanup

Owner stdout is <=1005 canonical bytes with independently validated original role
semantics/digest; observer retains its three <=512-byte frames/1536 lifetime and
exact false/closed/EOF guard. Helper stderr is empty. Invalid/extra/partial/error/
overflow output suppresses candidates. Valid bytes remain provisional; they prove
no worker C/EOF/Wait, source/kernel/bridge/driver/observer/OS absence or catalog
acceptance.

Foreground supervision uses an explicit host scheduling seam. stdout/stderr share
one <=131072-byte lifetime cap; retain hashes/count only, never raw diagnostics or
parsed PIDs. Stop signals only the held process handle. Early exit, failed signal,
nonzero/missing real Wait state, forced I/O timeout, late callback or uncertain
close fail. Natural EOF, real ProcessState/Wait, readers, deadline callback,
endpoint/route closes and final source guards join separately. Postmaster Wait
cannot prove descendant absence. Native PostgreSQL executable/library admission
and server constructor are absent; a synthetic child cannot provide them or a
live target.

Cancellation marks failure and interrupts owned handles, retaining pending
methods until they return. Copies share stop/join/outcomes; concurrent stop/join
runs once. Invalid later operations cannot revive cached success or candidates.
Missing natural EOF/reap, failed Kill/close and uncertain route remain strongly
rooted through GC. Confirmed local release proves no child-copy/descendant/server/
VM/key teardown; full protocol and same-VM ownership remain separate.

Integration exposed a packet-original close edge: failed close left that close
pending for teardown to try again. Record the attempt before calling Close,
preserve its error/reference/uncertainty, and never retry the original, including
raw-FD teardown. Descriptor reuse cannot trigger a second close. Portable once/
failure tests cover the scheduling record; the native correction is unexecuted
and historical packet receipts keep their original sources.

## Evidence and limits

Real host children exercise exact Env/Dir/FIFO-fd3, role/observer output, pipes,
Wait and owned signals. Source/kernel/packet-route callbacks are synthetic.
An independently owned second host child holds inherited write ends after the
main child exits; its actual handle is separately killed/Waited. Main Wait or
forced EOF cannot invent that child's join; tests leave no unowned child.
Faults cover mutated commands, stderr/overflow/role/exit/missing Wait, failed/
delayed Start, pending source/route/bind/Wait/close callbacks, cancel/GC, copies,
concurrent stop/join, exact/one-over diagnostics and late terminal failure.
The independent proposal supplies the role golden/digest. Native artifacts are
cross-compiled only.

Initial static U1000/G204 logs remain retained. Exec paths are literal; two narrow
G204 annotations document the fixed reviewed executable, exact peer enum and
positive original deadline, no shell/caller path and pre-Start revalidation,
following existing getent guidance. The receipt binds final sources/artifacts/
logs and labels historical check limits. No runtime dependency, command/service,
workflow/paid automation, native VM/helper/database execution or deployed product.
Runnable controller/Owner/observer entry, full protocol/driver/OS absence,
PostgreSQL source/library/socket/target and same-VM preparation/key/SSH/teardown
stay open. Exact candidates/profile/measurements precede two fresh installs/
different OIDs and full LC/FC/PO/BK/RS/C/M/resource/schema/durable-runtime/startup/
operator/public/browser/performance/release gates. AWS and dedicated AMD64
performance remain deferred.
