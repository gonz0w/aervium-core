# M2 retained child sources, launch inputs and parent binding

Component delivery for [Core #286](https://github.com/gonz0w/aervium-core/issues/286)
and [Core #287](https://github.com/gonz0w/aervium-core/issues/287), under
[schema gate #110](https://github.com/gonz0w/aervium-core/issues/110).
Requirements M2-STATE-002, M2-UPGRADE-002, M2-OPS-002, M2-BUDGET-001;
[LC01–03/07–09 contract](../milestones/M2-bootstrap-control-plane/catalog-installed-fixture-custody-v1.md),
[LC Test Design](../milestones/M2-bootstrap-control-plane/catalog-installed-fixture-custody-test-design-v1.md),
[FC](../milestones/M2-bootstrap-control-plane/catalog-role-fixture-control-v1.md)
and approved M2 PRD/EDD/TDD remain authoritative.
Prerequisite Core PR #285 merged at
`19221426a4f16880d939cb81f7873b8d7fdce8ef`; reviewed head
`44806de38a6c4536fe07bb6c4669cb87c85e3955`, full CI 38907349811 PASS.
This new source/native composition has no installed executable or executed native
qualification. [Source review receipt](M2-catalog-child-admission-source-review-2026-10-16.json).

## Rooted source chain

A child holds thirteen fixed read-only records: bundle, seed, live target, the
five bundle executables, three public registry texts, metadata-only pwd.db and
getent. The concrete FreeBSD opener reuses retained no-follow/CLOEXEC descriptors,
walked ancestors and filesystem/ACL/flags/edge checks. No private PostgreSQL
config/PGDATA or master.passwd/spwd.db path is opened; pwd.db contents are never
read, hashed or copied. Public inventory must match the exact seed account and
effective private/operator/socket group plan.

Bundle/seed/target observations are provisional. Bounded initial reads and the
existing parsers establish shape, digest continuity and bundle → seed → target
linkage. The child does **not** turn the hash of an observed executable into its
expected hash: each executable uses its manifest row, including the frozen
worker's independently fixed size/digest. The manifest's observed digest alone
is not build authority. The actual inherited root-parent packet must authenticate
this target digest **and the target file's fixture ID** before either factory.
Root still constructs its expected target from independently held server/socket/
source records and separately pinned build/seed inputs; the root target parser
retains its exact expected-record comparison. The new target observer is only
syntax/linkage decoding and cannot manufacture root process/socket ownership.

Every guard revalidates held metadata, edges and bytes/digests, then the public
inventory. Binary hashing streams through <=65536-byte scratch; initial metadata
allocation stays within the admitted bundle/seed/target caps. Read helpers shared
with root keep its required pinned-digest behavior; provisional reads are confined
to those three fixed child metadata paths. Partial returned acquisitions are
owned before inspection. Initiated acquisition without a handle and failed close
retain uncertainty; close never retries a descriptor that may have been reused.

## Entry and parent observations

The fixed native constructor internally selects its capture, fd3 and source
providers. Caller-supplied host callbacks remain explicit scheduling seams in the
private portable tests; no exported product override is added.

The observed argv must be exactly fixed Owner/observer path, runtime/migrator and
the minimal positive original Unix-ns deadline. The environment is exactly PATH,
LANG and LC_ALL with their fixed values; order conveys no authority, duplicates
or extra entries reject. Native capture rejects alternate launch strings and
ambient/PWD injection before Getwd/path observations. Cwd must be `/`. The
serialized deadline only tightens the <=5-second wall registered before capture.
No hash, role name, database, PID, source path or environment override is accepted.

Kernel observations use actual getpid/getppid, the already admitted native
real/effective/saved UID/GID/group/taint capture, and fixed bounded
`kern.proc.pathname` queries for **self and the kernel-observed parent only**.
Self path must be the selected tool and parent path the fixed controller.
Non-root self credentials must match the selected seed peer (postgres for the
observer), including exact complete groups. Two immediate captures must agree;
owned group slices prevent buffer-reuse aliasing. Captures repeat around source
and descriptor guards. The inherited endpoint expects that captured parent PID
and the exact root credential profile, so a payload PID or same-UID foreign
sender cannot replace the parent. The first packet also compares the held target
fixture, without reading another admit or resetting counters.

These are fresh kernel/source **comparisons**, not an owned parent process handle,
atomic process snapshot or continuous proof against exec/reparent/PID reuse.
`getppid` exposes the kernel's original-parent field; pathname lookup has its own
visibility and lifetime limits. Errors/empty/truncated paths reject without argv,
readlink, PID-file or process-reconstruction fallback. No parsed PID is signaled.
Native parent death/reap, fork/tracing/PID reuse, source/executable continuity,
credential/FD inheritance and full entry syscall observations remain required
before installed admission. The root controller's distinct saved-ID/taint/source
profile remains an independent obligation.

## Lifetime and tests

The combined child lifetime registers before the first capture, then owns fd3,
partial sources and bootstrap. Copies share terminal state. Worker construction
follows the authenticated first root packet; the observer callback additionally
requires clean admission EOF. A pending capture/source guard/factory/observer or
close cannot disappear through cancellation, GC, elapsed time or a late nil.
Every earlier operation deadline has a retained watch; caller cancellation owns
an active watch while the guard is pending. Final bootstrap, descriptor, source
and watch joins plus the shortest deadline are independent success conditions.
Only actual confirmed local source joins may release their resource records;
failed combined attempts and uncertain sources remain rooted.

Host lanes include a real framed-worker subprocess with the independent role
golden/digest and seven records each way; observer composition covers both peers.
Kernel/ACL/packet/parent metadata and native source providers are synthetic.
Independent hostile vectors cover fixed entry strings, saved IDs/taint/groups,
parent/self/path changes, all thirteen held inode substitutions and restoration,
content/public inventory faults, target/fixture/credential substitution, partial
open/nil handle/close faults, stable-capture aliasing, copies, redaction and pending
initial capture/read/guard/factory/observer through cancellation/GC. A final-close
regression lets a source close return after successful local observer completion
and the shorter admission deadline; it must suppress success and still join each
source once.

Synthetic tool metadata is substituted only by private test setup after the real
metadata parsers, because a fake file cannot have the frozen worker's real hash.
The unmodified production constructor explicitly rejects those synthetic worker
bytes. This is not native executable/source authority. Required foundation,
focused race and host/FreeBSD analysis checks accompany the batch; native tests
are cross-compiled, unexecuted. PR CI records the exact signed final candidate
and required full quality/fuzz/BSD-build/isolated-worker/observer checks. An initial
G602 analysis finding in the bounded public-text index was removed by explicit
fixed indices; no suppression or weaker source policy was introduced.

## Source review and remaining admission

The immutable FreeBSD releng/15.1 snapshot
`893c7c99b60dd500a1ad30de667713e2400de15a` defines
[the fixed MIB constants](https://github.com/freebsd/freebsd-src/blob/893c7c99b60dd500a1ad30de667713e2400de15a/sys/sys/sysctl.h),
[getppid](https://github.com/freebsd/freebsd-src/blob/893c7c99b60dd500a1ad30de667713e2400de15a/sys/kern/kern_prot.c)
and [pathname lookup](https://github.com/freebsd/freebsd-src/blob/893c7c99b60dd500a1ad30de667713e2400de15a/sys/kern/kern_proc.c).
The MIB is CTL_KERN=1/KERN_PROC=14/KERN_PROC_PATHNAME=12 plus a bounded actual PID;
output is one NUL-terminated path in 257-byte scratch. Pathname uses PGET_CANSEE
and can refuse cross-UID visibility; no permission/sysctl relaxation is proposed.
An exited process without its text vnode yields an empty path, which rejects.
The native original/duplicate adapter and filesystem ABI remain separately scoped
source components; these snapshots do not qualify the running p5 kernel.

The same review batch now adds the [fixed worker launch and local collection](M2-catalog-child-worker.md) under Core #289. No installed controller/Owner/observer binary,
actual observer SQL/driver/OS-absence adapter, complete runtime FD inventory or
entry syscall trace is delivered here. PostgreSQL executable/library/server/live
socket custody, same-VM preparation/SSH/key/host supervision and exact build/module/
license/binary/profile/measurement-plan review still precede new guest execution.
Do not use the older root-only primitive receipt to qualify this changed source.
Then qualify two fresh installations/different actual OIDs and complete LC/FC/PO/
BK/RS/C/M/resource/catalog/runtime/startup/operator/public/browser/performance/
release gates. No full LC row closes from these components. Broader
#76/#104/#105/#106/#110 remain open. Frozen worker/B00/R00–03 are unchanged.
AWS comparison and dedicated AMD64 performance remain deferred. No runtime module,
workflow, service, deployment or live-system change.
