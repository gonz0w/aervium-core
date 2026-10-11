# M2 native identity-owner source-edge substitutions

Tracks [Core #171](https://github.com/gonz0w/aervium-core/issues/171), a bounded
slice of [identity acceptance #106](https://github.com/gonz0w/aervium-core/issues/106).
The [approved owner refinement](../milestones/M2-bootstrap-control-plane/live-identity-owner-v1.md)
requires retained source/edge rejection under M2-ID-004 / M2-OPS-001/002.
This change adds native tests to the
[private owner](M2-private-native-identity-owner.md), with no production behavior change.

The matrix uses actual non-root writer and migrator processes, actual kernel
capture, all fixed held source chains and the installed helper. Root controls
filesystem mutations in the separate disposable parent process. The existing
fixture marker and explicit native opt-in are required; these tests must never
edit host registries. Four hundred workers cover five source paths at forty
barriers per role:

| Retained path | Barrier coverage |
| --- | --- |
| `/etc/passwd` | After source acquisition, guards 1–38, retained guard 39 |
| `/etc/group` | Same forty barriers |
| `/etc/nsswitch.conf` | Same forty barriers |
| `/etc/pwd.db` | Same forty barriers; product retains metadata only |
| `/usr/bin/getent` | Same forty barriers |

Each parent prepares a distinct byte-identical regular replacement before the
worker acquires its sources. It preserves the original permission mode and root
ownership. At a fixed private barrier, the non-root worker proves that preceding
helpers are reaped and pauses. The root parent moves the original inode aside
and replaces the walked path. The owner must reject with no partial/result
authority and no later helper. Expected preceding children are zero after
acquisition, then `min(18, guard / 2)` at the numbered guards.

The worker confirms terminal lifetime, completed caller hook, every acquired
source FD returning EBADF, no pending child and no shutdown root before requesting
restoration. The parent restores and checks the original inode and source bytes.
Every copied/terminal owner and source remains invalid after restoration;
inventory is unavailable and no retry starts. Fixed one-byte fixture handshakes
contain no captured source/helper output. Production constructors retain nil
hooks and the production helper keeps nil stdin and its unchanged command boundary.

Rename/replacement also changes directory and possibly retained inode metadata.
These cases qualify actual path/inode substitutions; they do not independently
isolate every metadata/edge detection predicate. Source-constructor internal races,
ancestor replacements, in-place content, owner/mode/ACL/filesystem faults, full
credential/helper failures and native concurrency/deadline/completion acceptance
remain under #106. The [cancellation receipt](M2-native-owner-cancellation.md)
retains its own exact candidate, failures and scope.

The [candidate receipt](M2-native-owner-source-edges-receipt-2026-10-11.json)
binds source/pin hashes, byte-identical native rebuild/transfer, fresh patched
runtime/package provenance and verified teardown. All 403 matrix named checks
(400 workers plus role/parent checks) and 17 existing owner checks pass on
FreeBSD 15.1-RELEASE-p4. The matrix confirms 3,780 installed getent reaps; existing
regressions confirm 144 actual getent reaps and fixture-drain two synthetic
uncertain children. Host race checks pass 380 named tests with the standalone
helper-child skip preserved. Required source analysis and foundation/lint/68
regressions/redacted secret checks pass.

Every original source inode, permission mode and byte sequence is restored per
case, and no replacement/backup path remains. External fixture restoration is
byte-exact; original helper/runtime hashes remain unchanged. Fixture workers,
descriptors, private directories and package cache are cleaned; QEMU is stopped
and reaped, the loopback listener is closed, its ephemeral key is removed and
the original baseline checksum is verified. The current official errata index
matches all 31 prior reviewed advisory IDs; reused source/license/advisory
dispositions require the freshly verified identical installed bytes/manifests.
Historical source/package correspondence limits remain explicit; no
source-to-installed-binary reproducibility claim follows.

Direct worker exits do not aggregate coverage; host tests and cross-builds
cannot qualify this matrix. The existing 64-FD limit remains in use. Guest registry
restoration and helper/runtime hashes must pass before shutdown, and the original
VM baseline checksum must remain unchanged.

[Core #107](https://github.com/gonz0w/aervium-core/issues/107) remains blocked by
complete #106 acceptance; target/lock/database/runtime
and first-slice #105 remain open. AWS comparison and measured AMD64 performance
stay deferred. No dependency, workflow, API, persistent format, installer or live
system changes. Rollback removes tests and dated evidence without a data migration.
