# When does the controller allocate its queue?

For [Core #110](https://github.com/gonz0w/aervium-core/issues/110), keep
the [seven-row hypothesis](M2-controller-admission-2026-12-27.md) conditional.
The first poller allocation can precede the controller's pipe checks.
Even an exact match later cannot identify the executable, directories
or pipe endpoints. Leave the [measurement proposal](../milestones/M2-bootstrap-control-plane/catalog-installed-entry-measurement-proposal-v1.md)
on hold.

## Earliest evidence required

Compared both [offline controller builds](M2-full-catalog-entries-source-build-2026-12-27-refusal.json)
from signed source `f05e17cb5c6ad45572973917cfb1d05c82b4bdcc`. Built
`cmd/objdump` from the pinned Go 1.27.5 toolchain and inspected each
FreeBSD executable as data. Disassembly of the selected functions agreed
byte for byte. These are static call sites in the
[controller](../../internal/catalogprocess/full_controller_entry_freebsd_amd64.go),
in hexadecimal. They establish no execution history.

| Call site | Operation |
| --- | --- |
| 5d8936 | Create the 30-second outer deadline |
| 5d8975 | Check root credentials, jail, working directory and executable |
| 5d8ac0 | Mark a standard descriptor close-on-exec in the loop |
| 5d8b00, 5d8b20 | Wrap input and output |
| 5d8c36 | Create the initial read context |
| 5d8c77 | Capture the descriptor table |
| 5d8dcb | Read admission |

For a live outer deadline on a background context, [WithDeadlineCause](https://github.com/golang/go/blob/go1.27.5/src/context/context.go#L633-L657)
calls [AfterFunc](https://github.com/golang/go/blob/go1.27.5/src/time/sleep.go#L177-L179).
Follow `time.newTimer`, `modify` and [maybeAdd](https://github.com/golang/go/blob/go1.27.5/src/runtime/time.go#L644-L724)
to [addHeap](https://github.com/golang/go/blob/go1.27.5/src/runtime/time.go#L455-L461).
The latter calls `netpollGenericInit` at 467ac8 if needed. The
[initializer](https://github.com/golang/go/blob/go1.27.5/src/runtime/netpoll.go#L218-L228)
calls `netpollinit` at 444210, which calls [kqueue](https://github.com/golang/go/blob/go1.27.5/src/runtime/netpoll_kqueue.go#L22-L30)
at 444b52. An earlier runtime or package initialization may already
have created the queue. In particular, [os initialization](https://github.com/golang/go/blob/go1.27.5/src/os/file.go#L71-L75)
wraps the standard streams and an [already nonblocking descriptor](https://github.com/golang/go/blob/go1.27.5/src/os/file_unix.go#L144-L155)
can trigger polling. A later capture cannot locate the first allocation.

FreeBSD [creates a queue](https://github.com/freebsd/freebsd-src/blob/3eb35a58c777061124012cd868fda7e47771c022/sys/kern/kern_event.c#L1236-L1275)
through [falloc_caps](https://github.com/freebsd/freebsd-src/blob/3eb35a58c777061124012cd868fda7e47771c022/sys/kern/kern_descrip.c#L2244-L2266).
[Installation](https://github.com/freebsd/freebsd-src/blob/3eb35a58c777061124012cd868fda7e47771c022/sys/kern/kern_descrip.c#L2346-L2360)
requests the [first free slot](https://github.com/freebsd/freebsd-src/blob/3eb35a58c777061124012cd868fda7e47771c022/sys/kern/kern_descrip.c#L2157-L2180)
starting at zero. Slot 3 follows only if 0–2 are occupied and 3 is free
at allocation. If a temporary file occupies 3 then closes, the queue can
remain at 4. Keep rejecting that layout. The runtime [requests close-on-exec](https://github.com/golang/go/blob/go1.27.5/src/runtime/os_unix.go#L17-L19)
without checking the result. The controller [reads back the bit](../../internal/catalogprocess/packet_native_freebsd_amd64.go)
on its three standard streams. Neither fact proves that bit on the queue.

## Eight independent controls

A temporary host test overlay under the race detector reused the
[literal ABI producer](../../internal/catalogprocess/fd_table_test.go),
the [parser](../../internal/catalogprocess/fd_table.go) and the
[entry matcher](../../internal/catalogprocess/full_controller_entry.go).
Start with the seven synthetic rows and a fixed invented digest. Change
one row at a time, requiring distinct packed bytes in every case.

| Change | Cases | Same parsed table | Synthetic match |
| --- | ---: | --- | --- |
| Substitute equal-length paths in text, working directory or root | 3 | Yes | Yes |
| Substitute the two invented pipe identity fields on one stream | 3 | Yes | Yes |
| Move queue 3 to 4 | 1 | No | No |
| Remove nonblocking from input | 1 | No | No |

For the pipe controls, vary the little-endian 64-bit fields at offsets
304 and 312 of the [amd64 record](https://github.com/freebsd/freebsd-src/blob/3eb35a58c777061124012cd868fda7e47771c022/sys/sys/user.h#L346-L432).
The [pipe exporter](https://github.com/freebsd/freebsd-src/blob/3eb35a58c777061124012cd868fda7e47771c022/sys/kern/sys_pipe.c#L1670-L1671)
supplies these fields. The parser deliberately discards them and paths.
All eight variants parsed and the compiled gate rejected all eight.
Keep raw addresses and paths private.

The [root setup](https://github.com/freebsd/freebsd-src/blob/3eb35a58c777061124012cd868fda7e47771c022/sys/kern/kern_descrip.c#L4458-L4478)
can preserve an earlier [jail directory](https://github.com/freebsd/freebsd-src/blob/3eb35a58c777061124012cd868fda7e47771c022/sys/kern/kern_descrip.c#L4168-L4176).
Require independent evidence of inherited directories and of the owned
streams from launch through capture. A successful shape comparison cannot
supply this evidence or [loader identity](M2-entry-observation-review-2026-12-27.md).
No guest, observer or service was started.
