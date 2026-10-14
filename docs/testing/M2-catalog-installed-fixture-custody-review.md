# M2 installed catalog fixture custody — source and shape review

Date: 2026-10-14. Proposed [contract](../milestones/M2-bootstrap-control-plane/catalog-installed-fixture-custody-v1.md)
and [LC01–LC12](../milestones/M2-bootstrap-control-plane/catalog-installed-fixture-custody-test-design-v1.md)
under [Core #249](https://github.com/gonz0w/aervium-core/issues/249), parent #110.
Base: signed canonical Core #248, `d66d1f5d78be2981c4cdf340538dbe33a496ba09`,
tree-identical to reviewed head `0edec79e55270f9546962bcb9284da4c9dc2bf33`.
[Proposal vectors](../milestones/M2-bootstrap-control-plane/catalog-installed-fixture-custody-vectors-v1.json).
This is document/source/shape consistency evidence only: no launch parser, tool,
server, installation, kernel/FD/SSH/VM or native collection is implemented/run.

## Concrete missing boundaries and proposed decisions

The admitted FC design requires independent new tool digests and a complete held
target, but does not specify a bundle/seed/live-target format or first host
expectation transfer. A tool cannot independently trust a digest obtained only
by hashing its own installed bytes, and embedding mutually dependent executable
digests creates a recursive build equation. The proposal anchors expected tool
bytes in externally reviewed build records, uses an acyclic manifest → seed →
root-held live-target chain, and keeps process/descriptor custody separate from
JSON. New tool/ABI authority remains absent until the later actual build review.

A stopped standalone preparation receipt does not transfer a live guest. The
future composed supervisor must own the same VM/process/key/source/transport
objects continuously through preparation, setup/admin joins, restricted key
transition, collection and independent final teardown. PID files, parsed PIDs,
caller callbacks, reconstructed route metadata and local Close nil grant none
of this. The controller owns a fixed foreground server Start/Wait; collection
does not initdb or execute setup DDL. Guest death cannot join host callbacks.

The seed/target proposal preserves public-registry restrictions: pwd.db is
metadata-only and master.passwd/spwd.db are never opened, even by this controller.
Source/peer/target file readers and root-only HBA/PGDATA guards remain separate.
Directory records bind identity/security metadata, not mutable PGDATA directory
size/link counts; regular immutable leaves retain strict size/link/hash checks.
Ordinary identities retain their exact admitted groups; a separate root profile
is not an exception to their no-root policy.

## Immutable primary source review

Retrieve four files from the already reviewed FreeBSD releng/15.1 snapshot
`e38a7085f3a8ecd317c947591fe42b5ca9ab317b`; preserve exact hashes/lengths in the
[dated review receipt](M2-catalog-installed-fixture-custody-review-2026-10-14.json):
[env source](https://github.com/freebsd/freebsd-src/blob/e38a7085f3a8ecd317c947591fe42b5ca9ab317b/usr.bin/env/env.c),
[OpenSSH key restrictions](https://github.com/freebsd/freebsd-src/blob/e38a7085f3a8ecd317c947591fe42b5ca9ab317b/crypto/openssh/auth-options.c),
[session environment/exec](https://github.com/freebsd/freebsd-src/blob/e38a7085f3a8ecd317c947591fe42b5ca9ab317b/crypto/openssh/session.c)
and [sshd session source](https://github.com/freebsd/freebsd-src/blob/e38a7085f3a8ecd317c947591fe42b5ca9ab317b/crypto/openssh/sshd-session.c).
The source snapshot does not establish installed bytes, current package libraries,
actual SSH restrictions/FDs or a native patch profile.

OpenSSH builds USER/HOME/etc and invokes a forced command with the login shell's
-c path. Its restrict key option disables forwarding/agent/X11/PTY/user rc;
no later re-enabling option is proposed. Source alone does not prove effective
sshd options or absence of alternate keys/environment/authentication routes.
FreeBSD env implements -i by clearing its environment, -C by changing directory,
then execs the selected command. The proposal uses only fixed literals, three
entries and an absolute controller path; native entry must bind the real
sshd/shell/env execution chain before first tool execution. This is an explicit
proposed refinement to FC's direct-path forced command, not an already admitted
shell-free launch or a new installed package/module.

## Independent shapes and budgets

26 synthetic vectors use an independent Python JSON producer and independently
counted bytes/depth/nodes/container/string metrics. Hashes for new tools,
profiles/preparation/source receipts and UID/GID/PID/dev/inode/lease examples are
synthetic. Only the frozen worker's reviewed size/hash and original role golden
bytes retain existing authority; an example including them still grants no launch.

Five normal shapes measure 1838/2761/805/297/1127 bytes for bundle/seed/live target/
host admission/candidate. They fit the proposed inclusive limits. The candidate's
inner role slice is exactly the existing 1005-byte golden. Unknown/null/missing/
wrong source/path/hash/group/peer/target examples propose semantic rejection;
the future admission/custody parsers remain **unimplemented**. Do not call a
semantic expectation an exercised kernel or native test.

The unchanged existing canonical byte guard checks the independent wires and
50 exact/one-over metric probes by tightening each selected shape to its
independently observed byte/depth/node/container/string count. These are existing
byte-layer/shape checks, not acceptance at an unreachable semantic maximum or
implementation of the new formats. Structural success never supplies native
permission. The first vector review incorrectly expected the seven-key host
unknown-field example to pass a six-entry container guard; actual rejection was
correct. Preserve its original vector/log hashes and corrected expectation.
No code change or native execution follows from that correction.

## Checks, protected authority and next work

Run required `make check lint test secrets`, retaining exact candidate/log/pin
hashes. Only added/modified documentation and JSON select the existing foundation
CI lane; no selector/workflow/suppression/dependency change. Candidate-specific
receipt and PR link the actual results; no new behavior justifies repeating full
Go/native/product suites. Full binary/module scans occur on the later tools.

Product/module/query/worker/observer/packet/process/keycustody implementation,
builders and existing evidence compare unchanged against the signed merged base.
Preserve all original package/Go/Python failures, source-edge corrections and
subscription-dependent dependency-review skips. No baseline/hash is relabeled
as native installation or full catalog acceptance.

Merge admits only this proposed design and planned tests. Deliver the related
three tools/custody/target/FD/process/driver/supervisor plus fault/build review
within that approved scope next. Review their exact installed binary/source/
ABI/environment/profile before any native execution, then qualify two fresh
catalog installations and complete LC/FC/PO/BK/RS/C/M/resource/teardown matrices.
Broad #76/#110/#105/#106, runtime/startup/operator/public/browser/performance/
release stay open. AWS and dedicated AMD64 performance remain deferred.
