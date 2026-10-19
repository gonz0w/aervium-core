# M2 descriptor inspection and exec candidate review

The source-only [#302 construction/diagnostic correction](M2-native-fd-owned-negative-correction-2026-10-18.md)
retains the failed #300/#301 observation and proposes a child-owned extra kqueue
plus first/secondary closed parent failure records. It has no native result.

This document retains the historical #294/#295 source/build checkpoint. Its
[actual October 18 attempt](M2-native-fd-observation-2026-10-18.md) passes
SELF_TABLE, fails STDIO_EXEC and leaves four later cases NOT_RUN, with independent
outer cleanup PASS. The [diagnostic build checkpoint](M2-native-fd-diagnostic-candidate-2026-10-18.md)
has its own [actual #299 observation](M2-native-fd-diagnostic-observation-2026-10-18.md).
The [current #300 profile correction](M2-native-fd-profile-candidate-2026-10-18.md)
is separately signed/reproduced and unexecuted. GitHub owns live status; no
candidate review supplies broader native acceptance.

Review: [Core #294](https://github.com/gonz0w/aervium-core/issues/294), parent
[schema gate #110](https://github.com/gonz0w/aervium-core/issues/110).
Authority: approved PRD/EDD/TDD, [LC contract](../milestones/M2-bootstrap-control-plane/catalog-installed-fixture-custody-v1.md),
[measurement plan](../milestones/M2-bootstrap-control-plane/native-fd-measurement-plan-v1.md)
and [focused Test Design](../milestones/M2-bootstrap-control-plane/catalog-fd-measurement-test-design-v1.md).
Requirements M2-STATE-002, M2-UPGRADE-002, M2-OPS-002, M2-BUDGET-001.
This batch combines bounded private kernel observations, a complete manual
subprocess measurement candidate, host faults, source/build provenance and
same-lease host integration. No native execution occurs while preparing this PR.

## Source decisions and observation limits

FreeBSD snapshot `893c7c99b60dd500a1ad30de667713e2400de15a` is immutable source,
not proof of a patched running kernel. Review its
[kinfo_file layout](https://github.com/freebsd/freebsd-src/blob/893c7c99b60dd500a1ad30de667713e2400de15a/sys/sys/user.h),
[numeric MIB](https://github.com/freebsd/freebsd-src/blob/893c7c99b60dd500a1ad30de667713e2400de15a/sys/sys/sysctl.h),
[file export/packing](https://github.com/freebsd/freebsd-src/blob/893c7c99b60dd500a1ad30de667713e2400de15a/sys/kern/kern_descrip.c)
and [libutil reader](https://github.com/freebsd/freebsd-src/blob/893c7c99b60dd500a1ad30de667713e2400de15a/lib/libutil/kinfo_getfile.c).
Additional file/fcntl/process source hashes travel in the dated receipt.

These derive full 1392-byte records, path offset 368, eight-byte packed rounding
and KF_ATTR_VALID=1. The kernel emits negative pseudo-vnodes separately, then
increasing real descriptors. Bound 64 real plus six unique pseudo rows and their
packing; retain only FD/type/flags scalars. Return whole zero on failure. Check
positive and negative two's-complement ranges before narrowing. Clear transient
raw scratch after actual synchronous capture returns. Paths, addresses, pointers,
rights, offsets and raw records are neither retained nor printed.

The kernel drops descriptor locks during export and translates file flags without
FD_CLOEXEC. **A detached table supplies no atomic snapshot, ownership or CLOEXEC
authority.** One fixed 98304-byte self-only syscall uses no size query, retry,
arbitrary PID, procstat/libc subprocess or cancellation goroutine. A canceled call
waits for actual return and rejects late success. No installed tool calls this
provider or accepts the measurement helper's whitelist. Read-only numeric kqueue
flag diagnostics remain observations; owned Files/RawConn and recorded closes
provide independent local lifetime custody.

Reviewed Go 1.27.2 sources separately derive atomic Pipe2 O_CLOEXEC, FileConn
close-on-exec duplication/nonblocking setup and explicit FreeBSD exec mapping/
CLOEXEC clearing for selected stdio/ExtraFiles. The runtime creates one CLOEXEC
kqueue with EVFILT_USER wakeup on this target. Its open/mark interval and two
equal later snapshots are not exhaustive concurrent-exec proof or an installed
source/loader/runtime FD profile.

## Combined subprocess candidate

Real host self-child tests use explicit pipe pairs, fixed env/Dir, stdin marker
and EOF, bounded exact stdout, empty stderr, one actual zero Wait and joined
readers/watch/closes. Wrong output, stderr, overflow, nonzero exit, deadline or
pending actual callback followed by late nil cannot pass. Only retained Process
handles are signaled. Failed main-child exit never proves descendants absent.

The gated native cases are SELF_TABLE, STDIO_EXEC, FD3_ADOPT, WORKER_NO_LEAK,
CONCURRENT_EXEC and EXTRA_REJECT. They compose actual private fd-3 adoption/
mark/bind/duplicate/original-close with kernel getppid, actual recorded Start child
and credential packets/half-close EOF in both directions. A worker-like **test**
child runs while its parent's duplicate stays held. Four concurrent helpers must
exclude held original/duplicate/other pipe/source canaries. The historical negative
fixture assumed both pipe/kqueue inheritance at fd3. The #302 correction preserves
the pipe fd3 case and creates/holds the extra queue inside its own exec child.
Removing exactly that owned fd/type row must restore the unchanged positive
layout; unrelated errors cannot satisfy the control.

Each case retains its original <=5-second wall through nested work and cleanup.
The 25-second test and 30-second owned host command are failure backstops. These
are unmeasured source-derived hypotheses, not a frozen-worker replacement or
installed/native result. Normal selection skips both exact manual native entries.
The frozen pgx worker, isolated driver SQL/limits/locks/modules/notices stay fixed.

Build-only tooling authenticates the full cached compiler archive/tree before Go,
inventories actual local Go/test/embed/generated inputs, checks signed Git archive
bytes and builds offline in fresh caches. The pin overlay binds the prior signed
source commit, exact binary/argv/output and reproducibility. The explicit
`measure-fd` stage checks both source and final signatures/ancestry/pin before VM
acquisition, reuses complete BU preparation/current audit and stages once with
noclobber. Standalone prepare and historical measure-packet remain distinct.
Passing output stays provisional until independent VM/SSH/key/callback/pipe joins
and unchanged inputs/base image are confirmed. Guest death cannot join a pending
host callback; failed runs preserve private recovery evidence.

## Evidence and remaining acceptance

The final PR carries a fixed candidate pin plus dated source/toolchain/build/
module/license/check receipt. Artifacts retain native_executed=false,
native_result=null and installed_tool_admission=null. Source/host/cross/scan
evidence cannot fill native cases. Required CI targets the final signed head.

After exact maintainer review/merge, a fresh same-lease run may measure only that
candidate, preserving failed/NOT_RUN/partial observations and outer cleanup.
Changed source/binary/profile/command needs new review. Full installed root/Owner/
observer/frozen-worker FD/entry/stdio/loader/restricted-SSH traces, ordinary saved
IDs/taint/groups/fork/parent-death/reap, PostgreSQL server/library/socket/SQL/
backend-to-OS/ESRCH, host/VM/key supervision, two installs/different OIDs and full
LC/FC/PO/BK/RS/C/M/resource/catalog/runtime/public/operator/browser/release remain
open. Historical packet failures and subscription-dependent skipped controls stay
visible. AWS comparison and dedicated AMD64 performance remain deferred.

The [original fixed candidate pin](https://github.com/gonz0w/aervium-core/blob/9c375f56a6688c8b7ea6fca12a68cb18dd8500f9/docs/milestones/M2-bootstrap-control-plane/native-fd-measurement-candidate-v1.json)
and [dated receipt](M2-native-fd-measurement-2026-10-18.json) bind signed source
`703b95210133b48f58b364713c2d4d8a2a1e2c57`. Two independent fresh-cache offline
builds produce the same 9,207,014-byte FreeBSD/amd64 binary, SHA-256
`d4e1548e3389f0bd8f319f57bef156f661945d21ddd647a57e7574518ed35023`.
All 15,657 compiler/archive files are verified before and after both builds.
Native binary vulnerability scan, portable/host fault and source/native analysis
checks pass. The 117-input isolated observer manifest and seven unexecuted build
artifacts retain the same four-runtime/fifteen-selected external module/notices
graph and unchanged frozen worker. At this source/build checkpoint all six native
cases were NOT_RUN; the separate dated observation retains their actual partial
failure. Source-derived hypotheses and compiled artifacts do not replace execution.
