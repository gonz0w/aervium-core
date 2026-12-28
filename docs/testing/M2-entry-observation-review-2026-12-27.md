# Which SSH entry objects can the host identify?

For [Core #110](https://github.com/gonz0w/aervium-core/issues/110), keep
the [installed-entry measurement](../milestones/M2-bootstrap-control-plane/catalog-installed-entry-measurement-proposal-v1.md)
on hold. The host can check a separate declared dependency set for each
candidate executable. None of the observations reviewed here establishes
which images and objects actually ran for the owned SSH command.

## Independent package check

Using the [offline inventory](M2-installed-entry-review-2026-12-27.json),
rechecked all 12 archive digests and all 28 member sizes and digests.
A second decoder read the ELF64 program headers directly. For each dynamic
segment it located the string table in a file-backed load segment, bounded
names by the table length and compared the ordered needed names, SONAME
and search path tags with the inventory. All five executables specify
`/libexec/ld-elf.so.1`. The table excludes that interpreter and counts
each reachable SONAME once, including indirect dependencies.

| File | Direct | Reachable |
| --- | ---: | ---: |
| /usr/sbin/sshd | 7 | 17 |
| /usr/libexec/sshd-auth | 9 | 19 |
| /usr/libexec/sshd-session | 10 | 20 |
| /bin/sh | 2 | 4 |
| /usr/bin/env | 2 | 3 |
| /libexec/ld-elf.so.1 | 0 | 0 |

The [portable test](../../tools/tests/test_catalog_collection.py) compares
the actual names per file. In a temporary control, adding `libwrap.so.6`
to the dependencies of `env` left all 22 libraries reachable and passed
the previous aggregate check. The new check rejected that one row.
Neither [controller copy](M2-full-catalog-entries-source-build-2026-12-27.json)
had a dynamic segment or interpreter. This says nothing about objects
loaded by an earlier command or modules selected at runtime.

## Where execution evidence can be lost

The following source references use the same FreeBSD releng/15.1 snapshot
as the [entry review](M2-installed-entry-review-2026-12-27.md). They do
not attest to an installed kernel or its active settings.

- The kernel [announces exec](https://github.com/freebsd/freebsd-src/blob/3eb35a58c777061124012cd868fda7e47771c022/sys/kern/kern_exec.c#L983).
  The [process filter](https://github.com/freebsd/freebsd-src/blob/3eb35a58c777061124012cd868fda7e47771c022/sys/kern/kern_event.c#L519-L543)
  combines pending flags. Two replacements before delivery can look like
  one. Reading the [executable path](https://github.com/freebsd/freebsd-src/blob/3eb35a58c777061124012cd868fda7e47771c022/sys/kern/kern_proc.c#L2359-L2387)
  and [VM map](https://github.com/freebsd/freebsd-src/blob/3eb35a58c777061124012cd868fda7e47771c022/sys/kern/kern_proc.c#L2832-L2855)
  separately by PID cannot recover a replaced shell or prove that both
  reads sampled the same image.
- Even with [exec records](https://github.com/freebsd/freebsd-src/blob/3eb35a58c777061124012cd868fda7e47771c022/sys/security/audit/audit_bsm.c#L999-L1020)
  and [mmap records](https://github.com/freebsd/freebsd-src/blob/3eb35a58c777061124012cd868fda7e47771c022/sys/security/audit/audit_bsm.c#L1212-L1225),
  the image activator [loads the interpreter during exec](https://github.com/freebsd/freebsd-src/blob/3eb35a58c777061124012cd868fda7e47771c022/sys/kern/imgact_elf.c#L1389-L1407)
  and can [select an alternate path](https://github.com/freebsd/freebsd-src/blob/3eb35a58c777061124012cd868fda7e47771c022/sys/kern/imgact_elf.c#L1074-L1089).
  A later user mmap event cannot be assumed for that load. The
  [audit pipe](https://github.com/freebsd/freebsd-src/blob/3eb35a58c777061124012cd868fda7e47771c022/sys/security/audit/audit_pipe.c#L455-L485)
  can also lose records on allocation failure or overflow.

A future observer would have to connect the owned session to each process
and image transition, bind the actual interpreter and mapped objects to
verified files and detect missing coverage. Require rejection on ambiguity
or loss. Keep arguments, environment and raw process data private. No
observer was installed, no audit setting changed and no guest started.
