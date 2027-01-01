# Original controller admission window and SSH descriptor hypothesis

[Core #110](https://github.com/gonz0w/aervium-core/issues/110) requires
[LC05](../milestones/M2-bootstrap-control-plane/catalog-installed-fixture-custody-v1.md)
to bound the first frame and clean EOF. The [entry review](M2-installed-entry-review-2026-12-27.md)
covers the launch chain. This follow-up tests the controller before any
installed fixture, server or role helper is started.

## Deadline regression

The original native entry set the read deadline at start plus one second.
After root checks and descriptor capture the parser sampled another second.
A host deadline between those two bounds could move the pipe deadline
later. The parser could also accept buffered data after the first bound.

In the [virtual-clock test](../../internal/catalogprocess/full_controller_test.go),
startup consumes 750 ms. A host deadline at 1500 ms must leave the original
1000 ms read deadline unchanged. A 900 ms host deadline must shorten it.
A read returning exactly at 1000 ms and any subsequent frame must fail.
The pre-fix code extended the deadline and accepted late buffered data.
The same absolute deadline now covers descriptor capture, the pipe and parsing.
The outer 30-second wall and any earlier host deadline still apply.

## Controller output under the race detector

[Main run 53168349909](https://github.com/gonz0w/aervium-core/actions/runs/53168349909/attempts/1)
passed the ordinary output test and failed its first write assertion under
the race detector. The assertion combined a write error and a frame count,
so the cause cannot be determined from the 5.71-second total. A focused
race run of the same source passed. The test shared a four-second wall
clock across two independent validations of a large invented descriptor.
Expiry could also make a bad second digest appear to be rejected for
the expected reason.

The [output test](../../internal/catalogprocess/full_controller_test.go)
uses a virtual four-second deadline for the in-memory operations. Require
two ordered canonical frames, then refuse a bad second digest with no
output while the context is still live. A separate writer consumes exactly
four virtual seconds on its first call. Only the original runtime frame
may reach it and the controller must report failure. This checks deadline
handling without measuring native throughput. The production controller
and all native timing and cleanup requirements are unchanged.

## Synthetic SSH vector for review

This is a falsifiable expectation for an unjailed launch without tracing,
a controlling terminal or an inherited jail directory. The [FreeBSD exporter](https://github.com/freebsd/freebsd-src/blob/3eb35a58c777061124012cd868fda7e47771c022/sys/kern/kern_descrip.c#L4975-L5032)
and [ABI](https://github.com/freebsd/freebsd-src/blob/3eb35a58c777061124012cd868fda7e47771c022/sys/sys/user.h#L256-L298)
give the proposed order and values. Numbers below are invented test inputs,
never retained observations.

| Descriptor | Kind | Flags | Assumption |
| --- | --- | --- | --- |
| -5, -1, -2 | vnode | 1 | Text, working directory and root, in order |
| 0, 1, 2 | pipe | 35 | Both access bits and nonblocking after controller setup |
| 3 | kqueue | 3 | One runtime queue if 3 was the first free slot at allocation |

The [pipe constructor](https://github.com/freebsd/freebsd-src/blob/3eb35a58c777061124012cd868fda7e47771c022/sys/kern/sys_pipe.c#L502)
sets both access bits. The controller sets nonblocking before wrapping the
streams. Go 1.27.5 uses a [kqueue](https://github.com/golang/go/blob/go1.27.5/src/runtime/netpoll_kqueue.go#L22-L30)
with a [user event](https://github.com/golang/go/blob/go1.27.5/src/runtime/netpoll_kqueue_event.go#L15-L30)
on FreeBSD. The [queue constructor](https://github.com/freebsd/freebsd-src/blob/3eb35a58c777061124012cd868fda7e47771c022/sys/kern/kern_event.c#L1255)
sets both access bits. The first free slot during initialization remains
unproven. Close-on-exec requires independent flag checks. A disabled SSH
chroot cannot rule out an earlier [init chroot](https://github.com/freebsd/freebsd-src/blob/3eb35a58c777061124012cd868fda7e47771c022/sbin/init/init.c#L333-L336).

The portable test feeds literal ABI records to the parser and tests a local
matcher against omissions, duplicates, changed kinds and flags, neighboring
swaps, extra rows and a displaced queue. The compiled gate must reject every
case including the proposed layout. Do not adapt the table after observation.
An independently reviewed measurement must still establish the actual loader,
entry credentials, descriptor state and teardown on the exact candidate.

## Build and acceptance boundary

Signed source `6193aea7741c17fce601ddc440761de6943499ab` passed the
catalogprocess race suite. Two independent offline builds each produced
the [four entry artifacts](M2-full-catalog-entries-source.md) and the
[descriptor test](../milestones/M2-bootstrap-control-plane/native-fd-measurement-candidate-v1.json).
The descriptor build used the [existing procedure](../milestones/M2-bootstrap-control-plane/native-fd-measurement-plan-v1.md#independent-source-and-build-authority).
Only full_controller.go, full_controller_entry_freebsd_amd64.go and
full_controller_test.go changed among the 212 descriptor inputs. The new
test main and test binary differ. Both copies of the test binary are
10,224,583 bytes with SHA-256
`0068f0f4503285f30e223a7395df0577f14fab691f627a3f5dc772af239edf21`.

The [prior p8 result](M2-fd-p8-observation-2026-12-27.md) applies to its
original candidate alone. No case ran on the replacement. Source review
and compile checks confer no measurement approval or installed profile.
