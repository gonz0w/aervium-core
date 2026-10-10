# M2 isolated native kernel credential capture

Tracks [Core #94](https://github.com/gonz0w/aervium-core/issues/94), under the
[admitted local identity v1 contract](../milestones/M2-bootstrap-control-plane/local-identity-contract-v1.md).
`internal/localidentity.CaptureCredentials` adds read-only kernel observations
on FreeBSD 15.1/amd64. It returns detached `Credentials`; root, taint and
identity mismatches are captured faithfully for `Plan.CheckWriter` or
`Plan.CheckMigrator` to reject. It does not authorize startup or any operation.
Other platforms return zero metadata and `ErrCaptureUnsupported`, with no
registry/environment/`os/user` fallback. No dependency or command is added.

Each observation reads real/effective/saved UID and GID, supplementary groups
and `issetugid` through checked synchronous kernel calls. UID/GID outputs are
fixed 32-bit values. Group output uses a fixed 4,096-entry array in one call;
excessive membership causes failure rather than count/read retries, truncation
or unbounded allocation. IDs outside 0–2,147,483,647 reject. Capture normalizes
the union with the effective primary GID, sorting/deduplicating into its own
buffer. Zero IDs and taint remain visible metadata; role policy rejects them.

Two immediate normalized observations must agree in every triplet, taint and
group set. Error, change or range failure returns a zero result and fixed
`ErrCapture`, with no raw syscall diagnostic or retry. Sequential observations
are not an atomic kernel snapshot, and cannot detect an intervening change that
returns to its original values. Product credential mutation remains prohibited;
the eventual retained custody handle must capture/check again around inventory
admission and later operation boundaries. Returned metadata has no lifetime.

## ABI review

FreeBSD 15 moved native `getgroups` to syscall 595. Go 1.27.2's
`syscall.SYS_GETGROUPS` is 79, selecting `COMPAT14` behavior that places the
effective GID before supplementary groups. Capture explicitly uses 595 and
requires the selected 15.1 kernel family. This avoids depending on a legacy
kernel compatibility option. Go's test-only `SysProcAttr.Credential` still uses
the old `setgroups` ABI; fixture vectors prepend the effective GID so its first
entry is stripped without losing a supplementary group.

Primary source review uses FreeBSD commit
`e38a7085f3a8ecd317c947591fe42b5ca9ab317b`:
[syscalls.master](https://github.com/freebsd/freebsd-src/blob/e38a7085f3a8ecd317c947591fe42b5ca9ab317b/sys/kern/syscalls.master)
and [kern_prot.c](https://github.com/freebsd/freebsd-src/blob/e38a7085f3a8ecd317c947591fe42b5ca9ab317b/sys/kern/kern_prot.c).
The latter shows 32-bit group copyout, the COMPAT14 primary-GID behavior and
process taint after identity changes. No source code or native shim is copied
into the product. Native qualification independently compiles an installed-header
C probe checking ID widths and all four syscall numbers; source review alone
does not prove an installed kernel/build match.

| Test | Coverage |
| --- | --- |
| `TestCaptureStable` | Every triplet/taint/group change rejects, order/duplicate/primary normalization, independent result buffer, first/second observation errors, zero partial result and exact no-retry call count |
| `TestCaptureBounds` | Every UID/GID field and group ID range on either observation, exact group count cap, maximum ID and faithful zero/taint metadata |
| `TestUnsupportedCredentialCapture` | Other-platform zero result and fixed unsupported error |
| `TestNativeKernelCredentials` | Explicit disposable root VM only: root rejection, actual numeric writer/migrator, missing/extra/root groups, six real/effective/saved mismatches, in-process taint, real unprivileged-owner set-ID executable taint, cross-role rejection, 200 reads under FD limit 64 |
| `TestNativeKernelChild` | Parent executes each isolated credential scenario; standalone skip is not acceptance |

Native tests change identities only in disposable child processes. They use
synthetic supplied inventories with real numeric kernel credentials; no installed
accounts or NSS files are read or changed. Child contexts, wait/reap, fixed
case diagnostics and fixture cleanup remain bounded. Focused local tests/race
and native-selected vet/static/security checks precede one final full
security-sensitive checkpoint. No new parser or fuzz target is introduced.

## Open gates

The [native receipt](M2-kernel-credential-native-receipt-2026-10-10.json) binds
final compiled sources, binary, installed headers/build, test inventory and
VM teardown. It qualifies only this isolated kernel subset of M2-ID-003.
Installed account/group/NSS inventories, libc `getent` observations, executable
and source descriptor/ACL/FS custody, helper cancellation/termination and retained
lifetime admission remain open. Complete M2-ID-003/004, M2-CONFIG-002/OWN-001,
locks, peer/storage binding, schema/payloads and durable integration remain open.
A host skip or cross-build cannot qualify a native deployment. AWS comparison,
measured AMD64 performance and milestone/release acceptance stay deferred/open.
