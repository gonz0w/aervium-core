# M2 private custody-side helper relocation

Tracks [Core #161](https://github.com/gonz0w/aervium-core/issues/161), a bounded
sub-issue of the open [live identity gate #106](https://github.com/gonz0w/aervium-core/issues/106).
The [approved owner refinement](../milestones/M2-bootstrap-control-plane/live-identity-owner-v1.md)
places the fixed private process engine beside retained native source custody.
`keycustody` already imports `localidentity`; the relocation avoids an import cycle
without exposing a process runner or custody callback.

The engine consumes the merged detached query/per-slot comparison boundary.
Its fixed executable/profile, eighteen queries, 37 barriers, byte caps, shared
five-second deadline, cancellation/reaping, terminal failure and shutdown-required
classification remain unchanged. `localidentity` keeps the production parser,
immutable plan, kernel capture and pure comparisons. Test-only synthetic rows use
that production parser/policy; there is no second runtime lookup policy.
No product caller, public constructor, persistent format, dependency or workflow
is added. A private callback alone still does not establish held-source authority.

## Corrected regression and historical scope

The prior inherited-pipe test ran `held-pipe` under both subtest names, leaving its
nonzero-exit masking assertion unexecuted. The relocated test uses each mode and
requires the direct child to exit successfully or with code 17 as appropriate.
Both must classify inherited pipe cleanup as shutdown-required, suppress partial
results and reject reuse; the fixture separately removes the pipe-owning child.
Production cleanup logic is unchanged. Earlier JSON receipts remain immutable;
their named nonzero pass does not prove that branch actually ran.

## Candidate verification

Host race tests pass for `keycustody` and `localidentity` on Darwin/arm64 with
pinned Go 1.27.2, at 96.1% and 99.7% platform-selected statement coverage.
Required Go analysis (including the FreeBSD build selection) and foundation
checks pass. A fresh native test rebuild is byte-identical. These local results
do not qualify the complete owner or establish native race coverage.

The first disposable native attempt installed the root-owned test binary with
mode 0700, so its actual non-root numeric-role launchers could not execute it.
The process-mechanics cases passed, including both corrected inherited-pipe
exits, but the suite failed and supplies no complete native qualification.
Registries were restored byte-for-byte and the VM, listener and SSH authority
were removed with the baseline checksum unchanged. A fresh attempt corrects only
the fixture binary mode to 0755; production source is unchanged. Both attempts
are retained in the [dated native receipt](M2-custody-helper-relocation-native-receipt-2026-10-11.json).

The corrected serial suite passes 94 named checks from the selected inventory
of 16 compiled tests. Two standalone child-only fixtures explicitly skip;
installed tests run separately in their opt-in root fixture. Helper coverage is
84/86 statements for this package/candidate, not whole native custody coverage.
Actual non-root numeric writer and migrator processes each pass all eighteen
synthetic-child observations with fresh kernel/policy barriers; root rejects
before a helper starts.

Actual installed writer/migrator checks pass 24 positive sequences (432 reaped
getent children), including ten sequences per role under FD limit 64. Stale and
truncated public database enumerations reject after four total zero-exit children;
root and both unsafe NSS profiles reject before lookup. All 436 installed getent
children and 34 installed-fixture workers have confirmed exits/reaps. These
figures exclude the separately recorded numeric-role/synthetic mechanics suite.

The fresh FreeBSD 15.1-RELEASE-p4 snapshot retains the same reviewed getent,
libc, libsys, loader and COPYRIGHT bytes and selected vendor package sums;
`pkg check -s -a` passes before installation. Installed/running kernel, userland,
ABI/build identity, package inventory and post-test runtime hashes match. Official
[15.1 errata](https://www.freebsd.org/releases/15.1R/errata/) bytes are unchanged
from the previously reviewed 31 correction dispositions; the new receipt dates
that observation. Reviewed public source remains separately pinned; the
unresolved kernel prefix and lack of manifest source revision still preclude an
exact source-to-installed-binary/reproducible-build claim. Complete notices and
package-license limitations remain in the receipt.

Both VMs restored original registries byte-for-byte and removed fixture processes,
files, coverage and package cache. QEMU was stopped/reaped, both loopback SSH
listeners and ephemeral keys were removed, and the original read-only baseline
checksum remained unchanged. Reboot-time SSH failures ran no qualification
commands and remain recorded. Required full risk-sensitive CI is a separate
final signed-head check; this is no native race, performance or load-availability
qualification.

## Remaining acceptance

This qualifies only the relocated private executor. Actual held-source/kernel
composition, cancellation-owned lifetime, shared-copy invalidation, single release
and sticky close failures remain under #106. Held config/wrapping-key integration
remains under #107; target/lock/database/runtime and first-slice #105 stay open.
Installed tests parse detached public inventories in a stopped trusted fixture;
they cannot establish retained source lifetime or authorize an action.
Native/client/extended-fuzz runtime qualification remains batched at the first-slice
checkpoint. AWS reference and dedicated AMD64 measured performance stay deferred.
