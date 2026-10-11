# M2 installed FreeBSD identity helper qualification

Tracks [Core #100](https://github.com/gonz0w/aervium-core/issues/100) under the
[admitted local identity contract](../milestones/M2-bootstrap-control-plane/local-identity-contract-v1.md).
This checkpoint exercises the installed `/usr/bin/getent` through the
[private bounded executor](M2-helper-executor-components.md), as actual non-root
writer and migrator processes. It adds native tests and dated dependency evidence;
it does not export an invocation API or connect any product entrypoint.

## Fixture and checks

The opt-in `TestInstalledHelper` requires root, `AERVIUM_LIBC_NATIVE=1`, a fixed
disposable-fixture marker and one of five fixed fixture cases. The root test
launcher executes the current test binary as the synthetic writer or migrator,
with their private primary GID and exactly the operator/socket supplementary
groups. The observer keeps that non-root identity throughout all lookups.
Actual kernel capture and role policy run at every executor barrier. The helper
uses the fixed path, five-second sequence budget, environment, cwd and process
profile already covered by the executor's process-mechanics tests.

The root fixture lives only in a checksum-verified QEMU snapshot. BSD base `pw`
installs three synthetic accounts (UIDs 41001–41003), three private groups
(GIDs 41201–41203), an operator group (41301) and socket group (41302). It
preserves the VM's base accounts, installs `passwd: files`, `group: files` and
`hosts: files dns`, and sets the four public registry files to root/GID 0, 0644.
The fixture's root installer uses the base password-database tools; the non-root
observer opens only the three public text files and never reads `master.passwd`
or `spwd.db`. No host registry is read or changed. No personal accounts or raw
helper output appear in the receipt.

| Case | Required assertion |
| --- | --- |
| Positive, each role | Both complete enumerations, six UID/name and ten GID/name queries match every field/member; 18 successful reaped children and 37 actual kernel/policy barriers |
| Root, each selected role | Actual root fails the first kernel/policy barrier before any getent child starts |
| Stale public database, each role | Change a synthetic account's public text GECOS without rebuilding pwd.db; actual passwd enumeration exits zero, full comparison rejects after one reaped child, no partial result or executor reuse |
| Incomplete enumeration, each role | Build a valid public database omitting one synthetic account while leaving public text complete; actual enumeration exits zero, complete comparison rejects after one reaped child, no partial result or reuse |
| Unsafe NSS | Reject an identity DNS source and an unrelated custom module at the bounded public parser, before creating an executor or child |
| Restored positive | Restore the installed fixture and repeat both complete non-root sequences |

These are deliberately separate from taint/saved-ID regressions, synthetic
output/deadline/failed-wait tests and retained source substitution/ACL/FS tests.
Their earlier receipts retain their original sources. This observer uses trusted,
stopped fixture installation and detached text parsing; it does not prove live
registry/helper custody or grant startup/operation authority.

## Installed dependency boundary

Qualification binds the executable, resolved C/syscall libraries and ELF loader
to their installed package records, file digests and build provenance. Pinned source
review covers getent's passwd/group loops, libc files backends and NSS dispatch,
plus loader startup, library mapping and the libsys syscall macro/build profile.
Complete equality is required because enumeration can return zero after a missing libc entry. Identity `files` selects
the public pwd.db for a non-root effective UID and the local group file; the
whole admitted NSS grammar excludes custom, compatibility, remote identity and
cache modules. The reviewed utility/local lookup path contains no helper fork,
shell or secondary execution. This is evidence for that trusted installed
profile, not an arbitrary child-process-tree cleanup guarantee.

Root-installed libraries, loader, library mappings and hints remain in the
trusted host boundary specified by the contract. An empty helper environment
removes ambient loader overrides; it does not replace that root-installation
trust. Package/base updates require stopped processes and refreshed qualification.
The reviewed BSD-2-Clause and BSD-3-Clause source notices and complete installed
FreeBSD COPYRIGHT notice are retained by digest. A compilation-wide notice or
package license label does not assign one license to every libc/loader constituent. Distribution still
needs its own complete notice/manifest review; this checkpoint installs no new
Go/ports runtime dependency and does not redistribute FreeBSD binaries.

## Relocated candidate

The executor and these opt-in tests now live privately in `internal/keycustody`.
[Relocation evidence](M2-custody-helper-relocation.md) records the fresh candidate
under [Core #161](https://github.com/gonz0w/aervium-core/issues/161). Counts and
package coverage below describe the original October 10 candidate, not the new
package or a live owner. Historical receipt bytes and failed attempts are retained.

## Remaining admission

The [dated native receipt](M2-installed-helper-native-receipt-2026-10-10.json)
records exact source/binary/package hashes, current advisory disposition, failed
attempts and verified teardown. Both roles pass all 18 lookups, both zero-exit
divergence cases reject, and root/NSS rejection occurs before lookup execution.
Restoration and ten additional sequences per role under FD limit 64 pass: 436
installed getent children and 34 fixture workers (32 non-root, two root) have
confirmed exits/reaps. The
existing complete local identity package passes 322 named checks with six explicit
fixture-only skips and 97.8% statement coverage. This is native correctness
qualification, with no measured performance or availability-under-load claim.

Installed/running kernel and userland are 15.1-RELEASE-p4. All 31 advisories in the
[current 15.1 errata](https://www.freebsd.org/releases/15.1R/errata/) have correction
levels at p4 or earlier; the receipt retains each official advisory digest and
correction. This is dated base-system disposition, not a ports audit. The separate
host/CI Python advisory issue remains open.

The package file sums match getent, libc, libsys, loader and COPYRIGHT bytes;
`pkg check -s -a` also passes before fixture installation. Public source review
remains pinned to `e38a7085f3a8ecd317c947591fe42b5ca9ab317b`. The kernel declares
`releng/15.1-n283627-db6066678b33`; that prefix did not resolve in the public source
mirror during review, and installed userland package manifests contain no Git
revision. These records establish the observed vendor package/build provenance;
they do not assert exact source-to-installed-binary equivalence or reproducible
builds. A source-built alternative needs its own source/build qualification.

Two SSH attempts arrived during reboot and ran no checks/fixture commands. A
metadata query also requested absent optional FreeBSD-src; the three installed
runtime manifests were retained and the query repeated successfully without that
absent package. These failed attempts remain in the receipt. Fixture registries
were restored byte-for-byte, all test processes/temporary files were removed,
QEMU was stopped/reaped, its loopback listener and ephemeral SSH key were removed,
and the original baseline image checksum was verified.

Native component cases and selected FreeBSD vet run locally; required CI supplies
the complete security-sensitive Go checkpoint. No product source changed, so this
PR does not request another local IAM/STS/client/fuzz checkpoint. M2-ID-003
installed lookup evidence is separate from complete M2-CONFIG-002/OWN-001.
The sole live custody owner must still compose kernel policy, retained source
descriptors and the private executor, expose only an admitted selected name,
invalidate all authority on failure, and honor mandatory shutdown when helper
cleanup cannot be confirmed. Target/PGDATA identity, ownership locks, database
admission, schema/payloads and durable startup remain open. AWS comparison and
measured AMD64 performance remain deferred.
