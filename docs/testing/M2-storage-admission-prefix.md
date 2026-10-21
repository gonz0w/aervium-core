# M2 configured-target and environment-lock source prefix

This source slice implements the next functional prefix after held control/identity
composition: the eight configured directory anchors and the stable environment
file lock. The admitted [configuration contract](../milestones/M2-bootstrap-control-plane/config-target-contract-v1.md)
permits isolated target/ownership implementation. Core #108/#109 remain open;
their native and database acceptance dependencies are unchanged.

The fixed private writer constructor takes only a config pathname. It uses the
original held config/identity lifetime, retains every partial acquisition before
inspection, and stops **before database connection or key admission**. Its distinct
private result exposes no descriptor, key material, mutation, listener or command.
The existing isolated control/key constructors retain their separate behavior.

On FreeBSD 15.1/amd64, eight independent no-follow directory chains retain original
metadata, FS/ACL profiles and edges. Each final directory uses the previously
source-reviewed O_PATH ABI; PGDATA is never enumerated, read or reopened as a
readable directory. A leaf inode appearing anywhere in another anchor's chain
rejects; shared ancestors above both leaves are permitted. Directory entry size,
link count and timestamps may change; inode, ownership, mode, flags, FS/ACL and
edges remain fixed. This is configured-anchor separation, not immutable contents.

The existing root-controlled empty single-link `environment.lock` is opened
read-only/no-follow/CLOEXEC/nonblocking, inspected and retained. One guarded
`flock(LOCK_EX | LOCK_NB)` attempt returns a fixed busy classification without
waiting, creating, repairing or reopening anything. Retained revalidation requires
the original successful acquisition. Every later owner guard rechecks the same
holder. Failure/restoration/copies cannot revive that lifetime. Cancellation joins
the original operation; identity/control release precedes storage release, and the
original lock FD closes last. Any unconfirmed earlier close retains that lock and
sticky process-shutdown debt, with no retry of the original close.

Portable tests exercise unsupported/invalid construction, actual shared-lifetime
storage-fault invalidation, stale copies, cancellation joining and lock retention
on control/storage cleanup uncertainty. Their resource seam performs no filesystem
or lock operation. Host race checks, FreeBSD build/vet/static analysis and test
cross-compilation validate source selection only. Native target alias/ancestry,
non-root metadata-only PGDATA access, read-only flock contention, ACL/filesystem,
substitution and cleanup qualification are **NOT_RUN** on this candidate.

The next integration is the verified dedicated PostgreSQL connection/session guard,
followed by independent actual cluster/storage provenance and authoritative catalog
checks. The configured data directory alone does not exclude external WAL,
tablespaces, archives or temporary storage, and this prefix does not claim it does.
No actual cluster observation, key/file endpoint admission, schema acceptance,
provision/start/restart command or durable service workflow is completed here.
Native catalog baseline and database constructor qualification remain mandatory;
the consumed Core–Console C0 developer demonstration supplies no durability proof.
