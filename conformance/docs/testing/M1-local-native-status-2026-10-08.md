# M1 local native checkpoint status — 2026-10-08

The [independently verified Core record](https://github.com/gonz0w/bsdcloud-core/blob/0c74f94cc82228f0424de2169200f9c4ec17ec01/docs/testing/M1-local-native-status-2026-10-08.md) and [aggregate status receipt](https://github.com/gonz0w/bsdcloud-core/blob/0c74f94cc82228f0424de2169200f9c4ec17ec01/docs/testing/M1-local-native-status-2026-10-08.json)
qualify the complete FreeBSD developer checkpoint at merged Core
`ecfa8289e2b114f5d7381d8072525b57dfeeb70d` / Conformance
`1f4563f0411e88c410e46335fca6b54cb3970651`, with earlier Core
`358c34b09c76031344c9ce579897ef0bab9cfef7` for distinct-binary upgrade/rollback.
The module lock includes maintainer-reviewed Smithy v1.28.2.

FreeBSD 15.1-RELEASE-p4 passes 426 current and 157 earlier Core ordinary and race
outcomes, 68,276 Conformance outcomes, and all 788 separate client/operator cases.
The six integration skips are the five operator suites executed separately and
deferred performance. All 139 declared Conformance parent tests and exact ordered
180/60/181/77/170/120 operator inventories are independently verified, alongside
both Core inventories, source/tool/module/image/report/binary hashes and cleanup.

OpenBSD failed in `guest-sdk-tests-build` with no passing report and no usable
command failure receipt. The cause remains unclassified; elapsed time alone does
not prove a timeout. Both guests were removed and their unchanged baseline image
hashes independently verified. The Core diagnostics correction retains bounded
exception categories/errno and a source-bound failed receipt even when command
facts are unavailable. It requires maintainer review before a bounded OpenBSD
follow-up, followed by a complete independently verified checkpoint.

These runs use local QEMU TCG on Darwin arm64 with four CPUs / 4096 MiB and the
existing package/command deadlines. No hosted Actions dispatch or AWS call was
made. FreeBSD correctness evidence does not qualify OpenBSD, this documentation
revision, measured performance or M1/C1/C2. Earlier native, CLI and extended-fuzz
records retain their actual sources; final candidate client/fuzz/artifact
qualification remains separate. AWS reference and dedicated AMD64 performance
remain deferred and unfulfilled. Private reports, fixture credentials, guest
logs and audit captures remain outside Git.
