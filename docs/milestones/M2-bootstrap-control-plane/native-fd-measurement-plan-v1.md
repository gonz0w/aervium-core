# M2 descriptor and exec primitive measurement plan — v1

Status: source-only owned negative-fixture/parent diagnostic correction under
[Core #302](https://github.com/gonz0w/aervium-core/issues/302), parent #110.
The #300/#301 corrected profile was executed once and failed EXTRA_REJECT;
its failed evidence is retained separately. This amended source is NOT_RUN and
requires exact review, signed source/pins and two matching fresh offline builds
before any separately authorized native attempt.
Requirements M2-STATE-002, M2-UPGRADE-002, M2-OPS-002, M2-BUDGET-001.
Authority: admitted [LC03/04/07/08/11/12](catalog-installed-fixture-custody-v1.md),
[LC Test Design](catalog-installed-fixture-custody-test-design-v1.md),
[packet profile](catalog-native-packet-profile-v1.md),
[BU upkeep](../../engineering/native-builder-upkeep-v1.md) and approved PRD/EDD/TDD.
This is one kernel/descriptor security review with its implementation, faults,
host-stage integration and build evidence. Maintainer merge admits only this
exact bounded measurement after fresh preparation; no experiment runs in the PR.
Signatures, pins and synthetic passing cases do not infer human approval.

## Independent source and build authority

`tools/fd-measurement.py` is a build-only command unless called by the explicit
`catalog-builder.py measure-fd` stage. It reuses existing compiler/source/archive
primitives from `packet-measurement.py`, without changing the older packet pin,
dispatch or historical observations. Its new fixed Git-owned pin is
`native-fd-measurement-candidate-v1.json` in this directory. There is no expected
hash, command, plan, PID or profile override. The pin is a documentation overlay
after its clean signed source commit; no self/sibling binary digest is embedded.

The retained Go 1.27.4 candidate is historical. Follow the
[patch review](../../engineering/go-1.27.5-security-review.md) before preparing a replacement.

Before invoking Go, authenticate the cached Go 1.27.5 Darwin/arm64 archive against
the repository pin and compare every installed compiler/archive file and inventory.
Build offline in a new exclusive private directory with a fresh cache, GOPROXY/
GOSUMDB off, CGO disabled, FreeBSD/amd64, trimpath, buildvcs false and empty linker
build ID. Use a fixed environment (AMD64 v1, locale C, no ambient Go flags/experiments/search path),
verified GOROOT and exclusive private cache/temp/GOPATH directories. Inventory
all actual selected local Go/test/embed/assembly inputs plus fixed builder/plan/test sources, <=512 files and <=8 MiB combined. External product
modules reject. Bind generated test-main bytes, exact build arguments, toolchain
tree and binary size/hash; verify source Git archive bytes and compiler again
after build. Reproduce in a second fresh cache before execution admission.

The host checks clean signed final HEAD, explicitly verifies the pinned source
commit with the owner-restricted allowed-signers authority, proves ancestry and
compares actual Git archive bytes to every source hash before acquiring a VM.
Both source and final evidence commits retain verified signatures/DCO. Pin and
source inputs remain bound through independent terminal cleanup. The isolated
observer builder also compiles the new primitive/tests and retains its own
unchanged module/license boundary; its separate test binary is **not** this pin.

## Fixed kernel snapshot and evidence limitations

The private `captureNativeFDTable` queries only `os.Getpid()` with numeric
CTL_KERN=1, KERN_PROC=14, KERN_PROC_FILEDESC=33. One synchronous sysctl uses
98304 bytes of fixed storage, with no length query, retry, parsed-PID lookup,
external procstat/libc subprocess or early cancellation return. Error, ENOMEM,
truncation, malformed shape, canceled/expired context or late result rejects the
entire snapshot. Acquisition owns no new descriptor. Context must be live with
an existing bound <=5 seconds before the call; actual return must still join.

The source-derived FreeBSD/amd64 packed kinfo_file layout has full size 1392,
path offset 368, minimum packed size 376 and eight-byte alignment. Inspect only
size/type/FD/flags/KF_ATTR_VALID plus path termination/packing. Retain <=64 strictly
ascending unique real descriptors and <=six unique negative pseudo-vnodes before
the real table; reject unknown/obsolete types, invalid attributes, extra rows,
bad padding/length, duplicate/reordered descriptors or unbounded input. A maximal
70-full-record table is 97440 bytes. Paths, socket addresses, capability rights,
kernel pointers, file offsets and raw records are never retained or printed.
`pwd.db`, privileged password databases and ordinary account contents are not
opened by this observation primitive.

**kf_flags does not include FD_CLOEXEC.** A table row cannot establish retained
file/connection ownership, exact executed bytes, descriptor lifetime or atomic
entry/close-on-exec proof. The kernel walks descriptors while dropping/reacquiring
locks; consecutive equal snapshots are observations, not an atomic history.
Never adopt, close or signal anything from returned FD/PID integers. Read-only
F_GETFD diagnostics on the source-expected runtime kqueue remain non-authoritative;
actual held Files/RawConn and their recorded closure provide separate local
ownership. A missing/reused/changed value fails the probe; no repair or fallback.

## Exact root test entry and helper profile

Only the pinned test binary is uploaded, noclobber, into the existing root-only
preparation namespace as `catalog-native-fd-measurement-freebsd-amd64.test`, mode
0555, then hash-read back. Execute exactly the already reviewed base prefix
`/usr/sbin/chroot -u 0 -g 0 -G 0 / /usr/bin/env -i -C /`, the three literal entries
PATH=/usr/bin:/bin, LANG=C, LC_ALL=C, then the fixed binary and:

```text
-test.run=^TestNativeFDMeasurement$ -test.timeout=25s -- aervium-native-fd-measurement-v1
```

Require exact 15.1-RELEASE-p8, Dir `/`, real/effective/saved UID/GID 0, untainted
state, precisely supplementary group 0 and a successful actual
`security.jail.jailed` value of zero. Errors or any nonzero/unknown value refuse.
The [December 26 attempt](../../testing/M2-fd-entry-2026-12-26.md)
observed p8 after upkeep and failed the p7 candidate's shared entry gate.
Keep the historical PostgreSQL 18.7 receipt at its observed p7 platform.
For measure-fd only, check the exact p8 kernel and userland triplet and
FreeBSD:15:amd64 ABI after reboot, before runtime upload. Drift stops in
`fd-platform`. The executable independently checks the actual kernel release.
Other patch levels, malformed releases and release-syscall errors still refuse.
The replacement p8 profile has no native result.
No PTY or login environment. The base
prefix selects root credentials but chroot `/` is not filesystem confinement or
an installed LC03/04 private-password-file-absence/SSH-entry trace qualification.
Do not change accounts/groups. Ordinary native `go test` skips the manual root
and child probes; existing host-style exec regressions are distinct tests.

Each real helper execs **the same actual self test binary**, exact child test
selector, four-second test backstop, fixed token and one of plain/adopt/worker/
reject-pipe/reject-kqueue. No shell, credential override, alternate binary, API or worker replacement.
The parent retains explicit three pipe pairs, actual Start/process/one Wait,
bounded stdout, zero stderr, clean EOF, original context and cancellation watch.
Close child copies after Start; close stdin after the fixed nine-byte marker.
Read <=257 stdout bytes (256 accepted maximum plus one overflow discriminator)
and <=one stderr byte (any byte fails). All actual readers/watch/close/Wait calls
must return. Pending callback, timeout, unexpected exit, output or inherited writer
cannot turn into success from a killed main process or late nil result.

The measurement helper initializes its actual Go poller before layout inspection.
Its proposed layout is exactly three anonymous-pipe stdio descriptors with
FreeBSD FREAD|FWRITE access bits (3), cwd/root/chroot-jdir/text pseudo-vnodes,
exactly one runtime kqueue and, only in adopt/worker,
the actual held inherited packet duplicate. No extra pipe/socket/vnode/kqueue or
trace/TTY/duplicate/unexpected pseudo-vnode is excused. The chroot-jdir row is
required only with independent actual non-jailed guards; it supplies no prison,
path, namespace or confinement authority. The kqueue must read back CLOEXEC; inherited
stdio has CLOEXEC clear. This **test-helper** whitelist does not describe installed
controller/Owner/observer/frozen-worker source/stdio/Go runtime phases. Full entry
syscall/loader traces and production descriptor attribution stay separate.

## Cases and original bounds

| Case | Observable primitive, with no inferred broader qualification |
| --- | --- |
| SELF_TABLE | One bounded real self snapshot recognizes held known pipe descriptors with exact translated duplex access against independent Fstat, F_GETFL O_RDWR and CLOEXEC readback. Actual pipe closes and a subsequent capture join. No all-process inventory or arbitrary descriptor ownership claim. |
| STDIO_EXEC | Real owned exec has only admitted helper layout plus independent Fstat/F_GETFL O_RDWR checks for all stdio, exact env/Dir, actual pipe stdin marker+EOF, bounded stdout marker, empty stderr, zero Wait and joined readers/watch/closes. |
| FD3_ADOPT | One original anonymous credential seqpacket is the sole ExtraFile at fd 3. The child observes the initial deliberately clear CLOEXEC, executes production adoption/mark/wrap/original-close, retains the actual duplicate, exchanges one root-kernel-credential packet and shutdown EOF in each direction, then joins both sides. Expected parent is actual getppid; child PID comes only from actual Start. |
| WORKER_NO_LEAK | While the production duplicate remains held, that helper starts a separate plain worker-like **test** process with explicit stdio and no ExtraFiles/credential override. Its complete layout must exclude the bridge; afterward duplicate guards, packet exchange, EOF and all parent/child joins still pass. Not a new frozen-worker or installed Owner result. |
| CONCURRENT_EXEC | Keep both anonymous originals, FileConn duplicates and a read-only held self-executable source canary while four real plain test helpers exec concurrently. Every helper requires the complete layout and joins. No source/bridge/other helpers' pipes may leak; source-derived kqueue/CLOEXEC timing is still not an atomic inheritance history. |
| EXTRA_REJECT | Inherit one unexpected real pipe at fd3, then execute a separate stdio-only child which creates and retains one real extra kqueue after exec and runtime poller initialization. Its owned syscall result (>=3, checked before narrowing), CLOEXEC/readback and actual type isolate the deliberate canary; no fd3 queue assumption. The full parser and two equal jailed-guarded snapshots must succeed; removing exactly one known fd/type row must restore the unchanged positive layout while the complete plain-helper whitelist rejects. Duplicate/missing/wrong-type/other faults reject. Exact rejection output and all process/pipe/owned-close joins required. |

Each case starts one original <=5-second context **before** acquisition/exec and
does not renew it for nested/concurrent children, I/O or cleanup. Child local
3.5-second bounds tighten work, never replace the retained parent wall. The
25-second test and 30-second owned host command are failure backstops; expiry
does not prove callbacks joined. No DB connections, catalog collection, server,
network listener, installed service or product key. At most one anonymous pair,
four concurrent plain children; independent cases cannot be counted as FC database
opening attempts or as renewed collection budgets. Every case's final cleanup
requires packet/pair/inherited registries empty after its own LIFO resource joins,
including Fatal paths. Unknown close/descendant/inheritance remains failed.

## Source-derived chroot and anonymous-pipe corrections

Immutable FreeBSD source `893c7c99b60dd500a1ad30de667713e2400de15a`
shows [pwd_chroot](https://github.com/freebsd/freebsd-src/blob/893c7c99b60dd500a1ad30de667713e2400de15a/sys/kern/kern_descrip.c#L4283)
initializing pwd_jdir when absent. The FD exporter emits that field independently
of credential prison status. The fixed chroot `/` launcher therefore requires
exactly four pseudo rows: cwd/root/chroot-jdir/text (-1/-2/-3/-5). Missing,
duplicate, trace (-4), TTY (-6) and unknown rows still reject. Row -3 is not proof
that the process is jailed, nor does accepting it prove its pathname or confinement.

The independent [kernel status handler](https://github.com/freebsd/freebsd-src/blob/893c7c99b60dd500a1ad30de667713e2400de15a/sys/kern/kern_jail.c#L4769)
returns the calling credential's actual jailed state. At entry and before/after
**every measurement table capture**, require a successful zero from the literal
`security.jail.jailed`. Go's bounded name-to-MIB lookup and exact four-byte
SysctlUint32 read reject error/size mismatch; any nonzero uint32 rejects, including
unknown values. Native callers fix both status and capture functions; host fault
callbacks are explicitly synthetic. Invalid/unbounded/canceled contexts cannot
enter callbacks. Pending status/capture callbacks must return before cancellation
rejects the whole table; a late zero/nil cannot revive it. Do not retry, cache a
status, renew the original context or infer atomic namespace history. The existing
FD export remains one fixed self-only sysctl, with no sizing/retry/fallback.

[Anonymous-pipe creation](https://github.com/freebsd/freebsd-src/blob/893c7c99b60dd500a1ad30de667713e2400de15a/sys/kern/sys_pipe.c#L502)
initializes both endpoints with FREAD|FWRITE. The translated kinfo access value is
3; independent F_GETFL's O_ACCMODE value is O_RDWR (2). For every stdio row require
anonymous-pipe type and exact access 3, permitting only the existing NONBLOCK bit
to vary. Reject one-way/missing/append/other flags. Actual held pipes and inherited
stdio additionally require Fstat's pipe type and independent F_GETFL O_RDWR; retain
the separate CLOEXEC readbacks. Protocol stdin/stdout/stderr wiring and marker/EOF
checks do not establish kernel read-only/write-only permissions.

The #298 observation reports CHILD_LAYOUT_PSEUDO, without a raw row/path or prison
value. The chroot explanation and separate duplex correction are source-derived;
new actual status/access validation is unexecuted. No changed binary or extra
guest probe runs with the failed observation. Source hashes, exact new pin and two
fresh-cache builds accompany one review batch before replacement execution.

## Fixed child-failure diagnostics

The October 18 first execution failed STDIO_EXEC with only its fixed generic
parent message; the actual child predicate remains unknown. Its separate dated
receipt preserves SELF_TABLE PASS, STDIO_EXEC FAIL and four later NOT_RUN cases.
The #298 candidate added fixed diagnostics without changing acceptance. The
current replacement keeps those diagnostics and proposes only the strict profile
corrections and independent guards specified above.
After a nonzero actual child Wait and reader joins, inspect at most 256 captured
stdout bytes for exactly one known self-test failure grammar. Only an exact
reviewed literal maps to a fixed CHILD_* code. Capture/recapture, layout bounds/
pseudo/stdio/bridge/unexpected/missing/kqueue-count, flag readback/CLOEXEC, changed
snapshot and expired original bound remain distinct failures. Other existing
child entry/poller/input/adoption/packet/worker/join/output predicates map to fixed
classes. Guarded-table jailed-status rejection has its own fixed code; entry
still fails its fixed profile check. Trace/TTY and
stdio type/access/duplicate predicates remain distinct. Unknown, malformed,
multiple, private, partial or oversized output maps
only to CHILD_UNCLASSIFIED. Never print raw captured text or spawn/kernel errors.

These codes are diagnostic evidence after failure, never an output acceptance,
ownership, CLOEXEC or process/descendant-absence oracle. Zero-exit wrong/partial
output, stderr, timeout, reader/close/watch uncertainty and failed Wait still
reject. Beyond the explicit source-derived pseudo/access correction and
read-only status/F_GETFL checks above, no runtime/extra-descriptor policy,
environment, invocation, budget or success summary changes. Portable hostile-output and real host failed-child
regressions must pass. A new signed source/archive/pin and two fresh reproducible
builds require review/merge before the replacement runs; no guest diagnostic
probe or second attempt accompanies the failed observation.

## Same-lease upkeep, publication and recovery

The explicit `catalog-builder.py measure-fd` stage loads only the new fixed pin.
Standalone prepare and measure-packet keep their distinct dispatch/result fields;
there is no automatic experiment, Actions workflow, service or paid automation.
Use one fresh owned QEMU TCG snapshot, complete existing authenticated package/
removal/patch/reboot/runtime/library/current-audit preparation and retain the same
concrete VM/transport/key lease through staging, this command and terminal teardown.
A stopped prior receipt cannot hand off; no partial resume, overwrite or retry.

Require exactly all six canonical names/kind/version plus `PASS`, zero exit and
empty stderr. PASS-only, skipped/partial/extra output, changed sources/binary,
wrong patch/entry, parser/type/flag/close mismatch or failed current audit rejects.
Do not publish raw tables, FD/PID/credential/path inventories, raw spawn errors,
private stdout/stderr, credential-bearing captures or keys. Public receipts bind
only candidate/tool/source/profile hashes, case statuses and independent joins.

Only after actual owned VM/SSH/key/process/pipe/reader/writer/watch joins, unchanged
immutable baseline and unchanged signed source/pin inputs may overall `passed`
be true. Inner `local_measurement_pass` is private provisional evidence and never
overrides failed outer teardown. Main-child exit/kill does not prove descendants
gone; failed execution requires independently confirmed disposable VM teardown.
Host callbacks remain held until their own actual return even after guest death.
Failure retains private recovery records and named NOT_RUN/failed lanes.

The exact candidate's signed source/build/pin/plan PR must be reviewed/merged
before any fresh execution. A source, plan, toolchain, binary or invocation change
requires a new reviewed candidate. The later actual result belongs in a separate
execution issue/receipt; historical packet failures and skipped controls remain.
No complete ordinary-account/saved-ID/taint/15–16-group/fork/parent-death/reap,
installed source/SSH/loader/stdio/runtime FD trace, server/PG/library/SQL/backend/
OS-ESRCH, same-VM full fixture, two-install/different-OID or full LC/FC/PO/BK/RS/C/M/
resource/schema/runtime/operator/public/browser/release gate closes here. AWS
comparison and dedicated AMD64 performance remain fully deferred; TCG supplies
no physical performance evidence.

## Owned negative fixture and closed parent failure proposal (#302)

At immutable reviewed FreeBSD source
`893c7c99b60dd500a1ad30de667713e2400de15a`,
[kern_event.c](https://github.com/freebsd/freebsd-src/blob/893c7c99b60dd500a1ad30de667713e2400de15a/sys/kern/kern_event.c#L1136)
passes cponfork=false for ordinary kqueue; fork allocation rejects without
KQ_CPONFORK (lines 2891-2899), and the descriptor-copy path omits that queue.
Pinned Go uses ordinary fork before ExtraFiles duplication. This corroborates the
old fixture mismatch, not an attestation of the running patched kernel or proof
of the failed run's Start errno. Do not introduce a new kqueuex syscall/authority.
Create the deliberate queue inside the exact child and retain its actual File
through inspection. Never select a handle for close/adopt from a detached table.

Parent failure diagnostics retain the first observed closed operation, secondary
closed operation/cleanup classes, and the closed child code after actual Wait and
reader joins. Deferred close failures cannot replace the primary code; every such
outcome remains failed. Unknown/private data produces fixed unclassified values.
Native entry uses literal real operations, with no global or caller-selected
fault injection. Per-call portable seams support deterministic actual-close/read
failure regressions and cannot supply native evidence. Existing child capture
257/256-byte bound, one-byte stderr rejection, original context, exact success
output, Wait/watch/reader/close joins and all production predicates stay fixed.

Historical pins retain their original signed sources, binaries and failed/unrun
receipts. They cannot admit the later campaign reservation correction. The fresh
source-binding batch signs an exact qualification source, builds twice from
independent exclusive offline cache/output trees, and binds a descendant pin to
that source's complete inventory and artifact. Current bytes, signature, ancestry
and archived source comparisons remain mandatory; a canonical squash is never
substituted for a different signed source. Native execution/result/admission stay
false/null, and a new exact reviewed packet and human approval remain required.
Neither source rebinding nor #302 authorizes a retry. Full installed/native/
catalog/runtime gates stay open.
