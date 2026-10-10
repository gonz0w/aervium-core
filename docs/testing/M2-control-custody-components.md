# M2 read-only native configuration custody component

Tracking: [Core #88](https://github.com/gonz0w/aervium-core/issues/88).
Parent: [admitted configuration/target v1 contract](../milestones/M2-bootstrap-control-plane/config-target-contract-v1.md).
The [portable parser](M2-config-components.md) is maintainer-merged through
[Core #87](https://github.com/gonz0w/aervium-core/pull/87), revision
`81e6a195047897ed0efa05d92d4ab5e71a0429ab`.

## Isolated scope

`internal/keycustody.ReadConfig` reads existing configuration through retained
directory descriptors, parses on the inspected file descriptor, binds the
parsed control location and operator GID, and revalidates the file/ACL/filesystem
and every walked edge. All descriptors close on success and failure, including
close failures suppressing a successful result. Diagnostics are fixed categories
without paths, raw file bytes or wrapped errors. No command imports this reader.

The supported initial profile is FreeBSD/amd64, 15.1-RELEASE kernel family,
local ACL-disabled UFS or local ZFS with the constrained three-role ACL below.
Other platforms return `ErrConfigUnsupported`; unsupported filesystems/unsafe
objects return `ErrConfigAdmission`. There is no portable pathname fallback.

Require root ownership throughout the chain, no ancestor special bits or
group/other mutation, a root-owned control directory exactly 0750 and a bounded
single-link regular file exactly 0640. Both GIDs must agree before parsing and
equal the parsed positive `operator_gid` afterward. The file must be named
`config-v1.json` at the exact parsed control location. Open flags retain no-follow,
close-on-exec and nonblocking behavior; creation is never requested.

ZFS control objects retain exactly ordered owner@, group@, everyone@ ALLOW ACEs
with undefined IDs, no flags and no named/inheriting/deny/audit entries. The
operator group gets required read plus directory search, and only ordinary
metadata rights beyond those; a file grants no group execute. Everyone gets
metadata only. Non-owner mutation rights always reject. Ancestors may permit
ordinary read/search with the existing protected-ancestor profile. Filesystem
inspection shares the existing pinned kernel ACL ABI/syscall helpers, while
wrapping-key metadata and private ACL predicates remain unchanged.

## Focused assertions

| Test | Evidence |
| --- | --- |
| `TestControlACLProfile` | Complete group-read/search, file execute exclusion, everyone metadata-only; all non-owner mutation bits, missing required rights, named/unknown/inherited/deny representation reject; group-readable profile still rejects as a private wrapping-key profile |
| `TestNativeReadConfig` | Inspected read returns exact synthetic values and bound location/GID |
| `TestNativeConfigRejections` | Owner/group/type/link/mode/size/path/JSON/ACL negatives on config, control directory and ancestors |
| `TestNativeConfigSubstitution` | Deterministic file/FIFO/content/mode/GID/ACL/directory/ancestor substitutions at before-open, before-read and after-read barriers reject without partial config |
| `TestNativeConfigGroupReaders` / child | Actual non-root numeric writer/migrator fixtures can read but cannot write/chmod/remove config or create control entries; a separate group cannot read |
| `TestNativeConfigDescriptorCleanup` | 200 valid plus 200 rejected reads under a 64-descriptor limit, with full fixture cleanup |
| `TestNativeConfigRejectedFilesystem` | Explicit disposable unsupported filesystem profile rejects |
| `TestUnsupportedConfigCustody` | Ordinary host/unsupported builds have no native fallback |

Privileged tests require an explicit disposable root lab with
`AERVIUM_CONTROL_NATIVE=1` and `/aervium-control-tests`. Unsupported filesystem
tests additionally require `AERVIUM_CONTROL_REJECT_FS=1`. Never point these fixtures
at an installed control plane. The isolated child environment and unexported
substitution hooks are test seams, not operator interfaces. Host skips and BSD
cross-builds do not establish native support. The existing key-reader inventory
is refreshed natively because its filesystem inspector is factored for reuse.

## Remaining acceptance

The [2026-10-10 native receipt](M2-control-custody-native-receipt-2026-10-10.json)
binds the final sources and binary on FreeBSD 15.1-RELEASE-p4. The complete ZFS
run passes 15 top-level tests / 77 named checks, including 25 config negatives,
nine config substitutions and shared key-reader regressions. Combined package
statement coverage is 87.1%. ACL-disabled UFS passes config reader/group/cleanup
tests, 22 metadata negatives, eight non-ACL substitutions and four selected
key-reader positives. Config rejection is separately observed on POSIX-ACL UFS,
NFS4-ACL UFS, tmpfs and nullfs over ZFS. Native C headers independently confirm
the kernel ACL ABI and permission masks before testing.

The initial fixture run failed because the restrictive lab umask masked requested
creation modes. Fixtures now explicitly set modes after creation; the failed
binary/jobs and dependent UFS preparation failure are retained separately.
Final-source reruns pass. Source/inventory/binary/rebuild/ABI/profile checks and
guest/host fixture, mount, md, SSH-key, QEMU and baseline-checksum teardown pass.
Shared key ACL-enabled-UFS negatives and actual remote/union filesystem fixtures
were not refreshed; no acceptance is inferred for them.

This covers only the inspected config read/change-barrier portion of
M2-CONFIG-002. Numeric UID/GID drop tests establish kernel file access, not an
installed OS-account or dedicated operator/socket group inventory. Actual
runtime caller real/effective identity, role selection and installed membership
checks remain open. Root fixture reads do not authorize a root runtime.

The returned parsed snapshot has no retained custody handle after return.
It cannot authorize a later operation by itself: startup integration must retain
and revalidate custody through target admission, lock acquisition and operation
lifetime. Environment/session locks, descriptor/inode/mount target separation,
PGDATA/actual cluster-storage binding, schema, provisioning, creation/flush/rotation
and database integration remain open. No file/installer/state writer or new
dependency is added. Historical native key-file receipts keep their exact sources;
they do not qualify this new group-readable control profile.

Full local security-sensitive verification runs `make check lint test secrets`
and `make go-quality`; native work focuses on this profile and shared-reader
regressions. Complete durable-runtime/client/extended-fuzz qualification remains
batched at the first-slice checkpoint. M1/C1/C2 and M2 acceptance are open; AWS
reference and measured AMD64 performance remain deferred.
