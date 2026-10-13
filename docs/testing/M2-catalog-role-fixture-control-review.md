# M2 protected-role fixture-control source review

Date: 2026-10-12. Scope: combined proposed design under
[Core #239](https://github.com/gonz0w/aervium-core/issues/239), schema gate #110.
Base: merged Core PR #238, `8fa27b5c9379047ae22ea84df979f00cb4beddf8`.
[Proposal](../milestones/M2-bootstrap-control-plane/catalog-role-fixture-control-v1.md),
[FC01–FC14](../milestones/M2-bootstrap-control-plane/catalog-role-fixture-control-test-design-v1.md),
[machine-readable review](M2-catalog-role-fixture-control-review-2026-10-12.json).
This is design/source consistency evidence only. No tool is implemented/installed;
no host FC, native syscall, observer, SQL, VM or server case is run.

## Primary source basis and proposed decisions

Verify the already-admitted official Go 1.27.2 Darwin arm64 archive SHA-256
`76812b213b1b2302c978d28fa52fa92d541704b9e7d9d5db8002c50e4018c4c5`.
Thirteen inspected syscall/FreeBSD credential/net/unixpacket/poll/CLOEXEC source
files match the archive and installed toolchain byte-for-byte; exact hashes are
in the receipt. FileConn duplicates the supplied file descriptor; both originals
and duplicates need explicit ownership. FreeBSD credential launch applies group
inventory before GID/UID when NoSetGroups is false. The net receive path uses the
platform CLOEXEC flag for received descriptors; this does not prove native FD
leak freedom under malformed/truncated ancillary input or concurrent launch.

Inspect immutable official FreeBSD releng/15.1 snapshot
`e38a7085f3a8ecd317c947591fe42b5ca9ab317b`:
[kernel Unix socket implementation](https://github.com/freebsd/freebsd-src/blob/e38a7085f3a8ecd317c947591fe42b5ca9ab317b/sys/kern/uipc_usrreq.c),
[socket credential layout](https://github.com/freebsd/freebsd-src/blob/e38a7085f3a8ecd317c947591fe42b5ca9ab317b/sys/sys/socket.h),
[local options](https://github.com/freebsd/freebsd-src/blob/e38a7085f3a8ecd317c947591fe42b5ca9ab317b/sys/sys/un.h) and
[Unix socket manual](https://github.com/freebsd/freebsd-src/blob/e38a7085f3a8ecd317c947591fe42b5ca9ab317b/share/man/man4/unix.4).
The persistent option supplies kernel SCM_CREDS2 per packet; its PID and
real/effective IDs are stronger than a payload claim. Group reporting is capped
at 16, so the proposal rejects 16 and requires a complete independently captured
1–15 inventory. PID lookup/reuse and controlled set-ID sender messages remain
limitations: use live held routes, independent source/saved-ID/taint guards and
terminal route death. FD passing needs explicit rejection cleanup. These are
proposed profile restrictions, not evidence of actual guest behavior. Snapshot
identity does not establish the inherited guest's patch/kernel ABI; native
layout, recvmsg EOF/truncation/rights, group and process tests remain mandatory.

The [PostgreSQL 18 monitoring documentation](https://www.postgresql.org/docs/18/monitoring-stats.html)
describes transaction snapshot behavior for collected statistics. The proposal
uses one fresh observer transaction and one pg_stat_activity query rather than
polling inside a cached snapshot. [Peer authentication](https://www.postgresql.org/docs/18/auth-peer.html)
and the fixture's actual local HBA/OS identity still need independent native
proof. A false result alone proves neither client cleanup nor observer disappearance.

The combined design now assigns concrete channel/source/credential authority,
seven successful packets per direction within the eight-packet terminal budget,
five deadline-permit handshakes, independently joined Owner/helper/observer paths,
four opening slots and a host supervisor that retains final fixture custody.
It preserves the admitted worker's fd/argv/env/credential rules; the new root
controller's credential override and fd-3 routes are distinct proposed tools.
New binary digests and observer pre-decode budget table remain unset until
reviewed implementation/build evidence; native entry requires those admissions.
No source review substitutes for FC/PO/BK or actual native receipt acceptance.

## Candidate checks and protected authority

44 protected implementation/query/module/tooling/fixture/prior-evidence
files compare unchanged byte-for-byte against the merged base. Product source,
worker source/lock/build, frozen B00/R00–R03, native inventory's null baseline and
historical receipts are unchanged. The already-reviewed worker's FreeBSD/amd64
authority remains 14,323,979 bytes with SHA-256
`c47d209f1d8f1ba9e21348a7b3db9caed0f26fea6e0ea08163d9d537007fb603`.
This is unchanged receipt authority, not a rebuild, fresh scan or native execution.
Historical G602, native SQL, Python/expat failures and skips remain preserved.

Run required `make check lint test secrets`: repository/content/local-link checks,
shell/Actions lint, all 68 existing tooling regressions and redacted secrets scan.
Verify checker pins and retain exact log hash in the receipt. No behavior changes
justify new implementation tests. The unchanged conservative selector chooses
full because PR guidance changes `.github/PULL_REQUEST_TEMPLATE.md`; exact signed
candidate CI must execute its existing checks, with actual results linked in the
PR after completion. This PR adds no workflow, paid automation or dependency.

Issue #239 stays open for maintainer admission. Complete FC01–FC14, PO/BK/RS/C/M,
native resource/catalog/runtime/startup/operator/public/release gates remain open.
After admission the coherent Owner/bridge/observer/supervisor implementation is
next; native entry separately needs reviewed #76 builder upkeep and exact new
installed binary/ABI/budget/profile authority. AWS comparison and dedicated native
AMD64 measured performance remain deferred.
