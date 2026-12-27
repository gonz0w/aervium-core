# M2 descriptor/exec primitive Test Design — v1

Status: owned child-local kqueue and bounded parent diagnostics correction under
[Core #302](https://github.com/gonz0w/aervium-core/issues/302), parent #110.
The #300/#301 candidate's October 18 attempt failed EXTRA_REJECT. Its failed
receipt remains unchanged; this source correction has no native execution result.
Authority: admitted [LC07/08/11/12](catalog-installed-fixture-custody-v1.md),
[LC matrix](catalog-installed-fixture-custody-test-design-v1.md), FC02/03/07/11/13/14,
approved PRD/EDD/TDD. Requirements M2-STATE-002, M2-UPGRADE-002, M2-OPS-002,
M2-BUDGET-001. This matrix separates passing portable/host tests and source/build
review from unexecuted native cases. No row infers installed/catalog admission.

| Lane | Independent oracle / required fault | Evidence boundary |
| --- | --- | --- |
| FD01 ABI and limits | Literal independently encoded packed headers/status/path; exactly 64 real + six pseudo rows, 1392-byte full records/97440 aggregate; wrong count, 65th real, duplicate/pseudo-after-real/order, bad type/flags/status, NUL/packing/padding, truncation/oversize reject with whole zero result. | Portable bytes, not kernel ABI proof. No raw path/address is retained/formatted. |
| FD02 acquisition | Exactly one actual callback with 98304 scratch; partial error/impossible count/nil/unbounded/canceled context refuse; pending callback through cancellation/GC cannot return until explicitly released, then late success rejects. | Host scheduling, not interruptibility of a native sysctl. No acquired FD or ownership token. |
| FD03 gates/profile | FD-only host gate requires matching installed kernel, running kernel and userland on p8 with FreeBSD:15:amd64 before runtime upload. Exact root/child argv only, no broad selectors, changed/additional arguments or stage; exact FreeBSD 15.1-RELEASE-p8 and successful release syscall, with older/newer/other/malformed releases and error-with-p8 rejected; independent exact cwd/root/chroot-jdir/text layout and duplex stdio bits (3, optional NONBLOCK); extra/duplicate/missing/trace/TTY/type/one-way/append/unknown stdio flags reject. Independent actual jailed-status zero is mandatory, never inferred from -3. | Portable shape, not installed entry/Go descriptor whitelist or native p8 acceptance. |
| FD04 owned exec | Actual host self child, fixed explicit pipes/env/Dir, stdin marker+clean EOF, bounded exact stdout/zero stderr, actual zero Wait/reader/watch/close joins. Nonzero, stderr, overflow, wrong output, cancellation and pending real callback with late nil fail. | Real host subprocesses; no FreeBSD ABI, credentials, FD inheritance or native receipt. |
| FD05 signed candidate | Clean signed source before compiler; complete actual local graph, no external product module, fixed source paths/caps, actual signed archive bytes, source ancestry/signature, exact compiler/archive tree, generated test main, offline reproducible fresh-cache build. | Host source/build authority only. Independent hostile binary/source/alias/escape/changed archive/missing/duplicate member and compiler/testmain/profile tests refuse. |
| FD06 host-stage entry | Pin refuses before VM acquisition; prepare never enters FD stage; fixed noclobber staging/hash/root command, original 30-second bound, exact six-case output. Hash/PASS-only/stderr/timeout/nonzero/source mutation rejects without retry. | Synthetic guest/real host composition only. Common BU teardown remains independently mandatory. |
| FD07 SELF_TABLE | Actual non-jailed-guarded self table and exact duplex access bits plus independent held File Fstat/F_GETFL O_RDWR/CLOEXEC, real closes and guarded subsequent snapshot. | Planned native root primitive, no all-process/atomic snapshot authority. |
| FD08 STDIO_EXEC | Actual self test child has exact helper layout after poller initialization, anonymous pipe type/duplex access plus independent F_GETFL O_RDWR, exact four chroot pseudo rows with actual non-jailed guards, stdio CLOEXEC clear, source-expected runtime kqueue CLOEXEC set, two equal bounded snapshots, actual stream/Wait/watch joins. | Planned native test helper only; table lacks CLOEXEC and cannot bind lifetime or whole entry history. |
| FD09 FD3_ADOPT | Kernel actual parent and real recorded Start child; one inherited original 3, production mark/inspect/wrap, original close before further application opens, held duplicate flags/layout, actual credential packet/half-close/EOF and both-side joins. | Planned root cross-process primitive, not non-root installed parent/target/source or ordinary account proof. |
| FD10 WORKER_NO_LEAK | FD09 route stays held while nested worker-like test execs stdio-only; grandchild full layout excludes bridge/other descriptors; parent route rechecks and all joins complete. | Planned native inheritance subset; frozen worker binary is unchanged and unexecuted. |
| FD11 CONCURRENT_EXEC | Both original/duplicate pairs held, four actual simultaneous stdio-only helpers, all exact layouts and clean joins. | Planned native race observation, not exhaustive interleaving/atomic CLOEXEC proof. |
| FD12 EXTRA_REJECT | Deliberately inherited actual pipe at fd3 and a separate child-created/held kqueue at its actual owned fd >=3 remain parseable but violate plain layout; remove exactly one known fd/type row to restore the complete positive layout, never assume the queue is inherited. Exact rejection response, zero Wait and complete joins. | Planned native negative control; no repair, silent unknown/runtime allowance or native result before execution. |
| FD13 final evidence | Exact signed candidate/pin/input/source stability; full preparation/audit and same concrete VM lease; real VM/transport/key/callback/pipe joins and unchanged base image after teardown. No inner pass publishes if outer failure. | Planned actual run; source/cross/host tests cannot fill this row. |

FD04 additionally requires exact known self-test failure grammar to map only to
fixed CHILD_* codes after nonzero Wait and actual reader joins. Independent
hostile/unknown/private/truncated/multiple/oversized output produces only
CHILD_UNCLASSIFIED; no raw text is formatted. Real host known/unknown nonzero
children retain cleanup failure and the expected redacted code. Layout diagnostics
preserved the #298 whitelist and negative controls without row/count/descriptor/
PID/credential/path output. That actual #299 attempt records CHILD_LAYOUT_PSEUDO;
no specific raw row, path, prison state or access value is inferred. The new
source-derived chroot/duplex profile and independent guards are a separate
unexecuted candidate requiring review.

FD04 now retains the first observed fixed parent operation class, all later fixed
failure classes and an independently closed child diagnostic. A later close must
not overwrite a child/Wait diagnostic, and an earlier close remains primary if
Wait also fails. Record independent pipe/deadline/Start (EBADF only when actually
matched)/input/callback/Wait/state/stdout-read/bound/mismatch/stderr-read/presence/
context and owned-close/kill classes. No raw operation errors or child text escape.
Per-call portable seams inject failure only; real operations/closes/readers still
join. The exact native entry fixes zero seams. Actual failed-Start, real child
failure plus late close fault, early close plus later child failure, stream bounds,
read/deadline faults and cancellation regressions remain host-only observations.

FD12 keeps the existing positive/production layout unchanged. After exact child
exec and actual poller initialization, the kqueue control creates/holds its own
ordinary syscall.Kqueue, checks its bounded owned fd, actual flag/access readback,
and two equal jailed-guarded table observations before rejection output. Exactly
one row must match that known fd and kernel type 5; removing only it must restore
the complete positive predicate. Missing/duplicate/wrong-type canaries, extra
queues/pipes, pseudo/stdio faults and invalid bounds cannot satisfy the control.
The inherited pipe remains its own fd3 control. No kqueuex/CPONFORK, arbitrary
snapshot-derived adoption, production whitelist expansion or native acceptance.

FD03 additionally requires synthetic guarded-capture faults: jailed=1/unknown,
error-with-zero, changed post-capture status, missing callbacks, capture error and
invalid/unbounded/canceled contexts return whole zero without inappropriate later
callbacks. Initial status/table/final status callbacks blocked through cancellation
must actually return before a late zero/nil rejects. Exactly one table read and
two actual status reads on success; no retry or context renewal. These host models
supply no measured kernel prison state. Every native measurement capture fixes the
literal kernel status reader and actual self provider. Trace and TTY remain fixed
redacted rejection classes. Public evidence cannot infer which raw pseudo row or
access value caused the historical CHILD_LAYOUT_PSEUDO result.

Native failure stops later cases; preserve FAILED/NOT_RUN separately. Tests do not
print native descriptor/PID/credential/path inventories or diagnostic error values.
Self-table/kqueue flag readback is observational and never causes adopt/close/
signal from a detached number. All explicit close attempts are single; uncertain
close/reuse fails rather than retrying a possibly replaced object. No case extends
its original budget, releases pending callbacks from elapsed time or equates Wait
with pipe EOF/descendant absence. Full installed FD/entry/loader/SSH/account/source/
server/SQL/two-install/complete catalog/runtime/release matrices remain open.
