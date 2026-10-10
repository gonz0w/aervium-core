# M2 read-only native key-file component

Component review: [Core #82](https://github.com/gonz0w/aervium-core/issues/82).
Accepted by maintainer merge of [Core #83](https://github.com/gonz0w/aervium-core/pull/83),
revision `6a6234b4ece5fea5cad99d1967bbb77bf9a4fd44`. The receipt retains its original
candidate status and exact source hashes; it is not whole-custody acceptance.
Parent: [admitted v1 custody contract](../milestones/M2-bootstrap-control-plane/key-envelope-format-v1.md).
The byte parser was maintainer-merged in [Core #81](https://github.com/gonz0w/aervium-core/pull/81),
revision `9344f560ad0ab6acb68d502e466af6a68b5856ef`.

## Scope and supported initial profile

[`internal/keycustody`](../../internal/keycustody/read_freebsd_amd64.go) opens and
checks an existing key file, parses the bounded ring on that same descriptor and
revalidates the file and directory chain. It creates/rewrites no key, file or
database state. The caller supplies an admitted service UID; file contents never
select that UID. Results/errors contain no pathname, file bytes or wrapped errors.

The implementation is enabled only on FreeBSD/amd64 and checks the 15.1-RELEASE
kernel family before its narrow ABI calls. Other kernels/platforms return an
unsupported error without a path read. Initial filesystem profiles are local
UFS with both ACL features disabled, and local ZFS with the constrained ACL below.
Unknown filesystem/version, union mount, remote filesystem, enabled UFS ACLs or
an unsupported ZFS ACL rejects. FreeBSD arm64 is a fail-closed cross-build;
OpenBSD's existing ephemeral developer behavior is unchanged.

Paths are absolute, unexpanded and component-clean; FreeBSD's 1024-byte path
limit includes NUL and names are at most 255 bytes. Every directory component is
opened relative to its retained parent FD with no-follow/directory/close-on-exec/
nonblocking flags. Directory owners are root or the expected service UID,
without special bits or group/other write; the immediate directory is service
owned and exactly 0700. The file is a single-link regular file, expected owner,
exactly 0600, with bounded size. The final entry is inspected no-follow before
the relative open and compared with the inspected open FD; a pathname is never
reopened for reading. The ring reader detects growth with its limit-plus-one cap.

Before returning a ring, compare device/inode, UID/GID, mode, link count, size,
mtime/ctime, filesystem identity/flags and ACL with their original observations.
Recheck the final no-follow entry and every retained directory edge. Access-time
updates are excluded. Unrelated ancestor directory modifications may therefore
reject a read conservatively. Close every held descriptor on success/failure;
close errors suppress the result. No automatic retry or replacement is provided.

## Effective ACL boundary and syscall audit

FreeBSD's [mount flags](https://github.com/freebsd/freebsd-src/blob/releng/15.1/sys/sys/mount.h)
identify local filesystems and ACL capabilities. UFS's
[pathconf implementation](https://github.com/freebsd/freebsd-src/blob/releng/15.1/sys/ufs/ufs/ufs_vnops.c)
confirms the ACL capability interpretation; native fixtures check both disabled
and enabled mount modes. ZFS mode bits alone are insufficient.

Read ZFS ACLs with `SYS___ACL_GET_FD` on each already inspected FD. Admit exactly
three ordered owner@/group@/everyone@ ALLOW entries, undefined qualifiers and no
inheritance, deny, audit or named-principal entries. Unknown fields/bits reject.
Non-owner mutation rights always reject. Private key files/directories also
reject non-owner data read/search; ancestors may permit read/search. Ordinary
metadata read rights are allowed. This is a conservative supported ACL profile,
not a general NFSv4 ACL evaluator or a blanket assertion that chmod removes ACLs.

The [FreeBSD 15.1 ACL kernel ABI](https://github.com/freebsd/freebsd-src/blob/releng/15.1/sys/sys/acl.h)
uses a fixed 4088-byte structure with 254 entries and 16-byte entries. Independent
native C header checks verify size and field offsets. Initialize its capacity,
bound/count-check returned active entries and compare only active entries;
unused storage is not ACL authority. Go's pinned `internal/syscall/unix/at.go`
supplies the reviewed pointer-lifetime pattern for the relative-open syscall.

Two line-specific G103 audit annotations cover only the syscall pointer casts:
the validated NUL-terminated component for `openat`, and initialized fixed ACL
buffer for `__acl_get_fd`. Neither pointer escapes its immediate syscall
expression. There is no general scanner exclusion, x/sys module, cgo runtime,
ACL subprocess or unreviewed library dependency. Required checks explicitly
vet/staticcheck/govulncheck/gosec this FreeBSD build selection as well as the host
selection, so native-only code cannot silently escape static inspection.

## Focused tests and evidence

Portable tests cover component-clean path boundaries and unsupported-platform
rejection. Native tests independently verify the C ABI, constrained ACL rules,
owner/mode/symlink/FIFO/directory/hard-link/size/grammar rejection, descriptor
flags and eight deterministic file/directory/ancestor/ACL substitution barriers.
A child process drops to synthetic UID/GID 20001 and proves the service-owner
read and wrong-authoritative-UID rejection. Repeated positive/negative reads
under a 64-FD limit check cleanup. UFS disabled/enabled ACL fixtures have their
own explicit acceptance/rejection runs. These tests create only disposable
public-pattern synthetic rings, never production key material.

Privileged native tests require the explicit isolated-lab flag and a fixture
root provisioned by that lab. Ordinary `go test` does not create a privileged
root directory or qualify skipped native cases. Full local quality includes the
existing ten Core bounded fuzz targets; native filesystem/ABI checks are a
focused component run, not repeated milestone-wide client/extended-fuzz work.
The [October 10 component receipt](M2-key-custody-native-receipt-2026-10-10.json)
records exact source, native binary and installed C-header hashes, an independently
compiled C ABI probe, applicable named cases, failed preparation attempt and
verified teardown. The native binary matches a fresh build from the recorded
candidate sources. Patched FreeBSD 15.1-RELEASE-p4 ZFS passes the full applicable
inventory (20 rejection and eight substitution cases; 84.1% statement coverage).
ACL-disabled UFS passes read, service-owner, descriptor-cleanup and open-flag
cases; both UFS ACL-enabled modes pass explicit rejection. UFS ancestors in this
fixture are ZFS. Other filesystem types/remote mounts reject in code but were
not exercised as native filesystem fixtures. Native test skips are conditional
child/negative-profile cases accounted for by their separate executions.

The disposable QEMU snapshot is stopped/reaped, synthetic files and md fixtures
are removed, ephemeral SSH authority/host keys are deleted and the original
baseline checksum is unchanged. The failed `freebsd-update` attempt is retained;
pkgbase update and reboot establish the final patched kernel/running/userland.
This component evidence does not repeat the complete M1/M2 qualification.

## Remaining admission

The return value is **not durable startup admission**. Integration must still
establish held ownership locks and key-path separation from database, backup,
export and one-time profile targets using component ancestry and opened-object
identity. The [configuration/target contract candidate](../milestones/M2-bootstrap-control-plane/config-target-contract-v1.md)
proposes that integration boundary separately; it is not implemented by this helper.
Creation, exclusive/fsync/parent-flush handling, atomic rotation, orphan recovery,
typed secret codecs, database identity and durable sealing capacity remain open.
M2-KEY-002 is incomplete until all applicable lifecycle, target and startup
checks pass; M2-KEY-001/003 and M1/M2 release gates remain open. AWS work and
native AMD64 measured performance stay deferred.

## Shared configuration inspector follow-up

The [read-only configuration custody component](M2-control-custody-components.md)
shares the descriptor/filesystem/ABI reader with this component. Its control
ACL predicate permits bounded group read/search; the wrapping-key metadata and
private ACL predicates retain their original restrictions. New focused native
key-reader regressions qualify the factoring on their own source hashes; the
original dated receipt above remains unchanged. Both readers return snapshots
and close descriptors, with locked runtime/lifecycle integration still open.
