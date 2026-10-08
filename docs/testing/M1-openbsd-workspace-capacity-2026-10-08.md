# M1 OpenBSD workspace capacity — 2026-10-08

The local builder places `/Users/cam/DEV/FWS` on OpenBSD's roughly 1-GiB root
filesystem. The [diagnostic receipt](M1-openbsd-workspace-capacity-2026-10-08.json)
records 1,033,648,128 total bytes there, compared with 121,427,367,936 bytes on
the persistent `/home` filesystem. A thin SDK-only diagnostic already allocates
268,492,800 bytes for its Go toolchain, 178,006,016 for its build cache and
16,023,552 for its module cache, leaving 345,440,256 source-filesystem bytes.
The complete lane additionally stages the Core toolchain/cache and builds both
Core revisions and six operator executables. That small source partition is an
avoidable capacity constraint.

These measurements do not establish the cause of the earlier SDK-phase failure
at Core `ecfa828` / Conformance `1f4563f`. It remains unclassified. A subsequent
attempt at reviewed Core `5d6557b` / Conformance `834c384` stopped earlier with
a nonzero patch-provenance command. The bounded patch-only diagnostic then
passed all three commands: 34 installed patches, installed-package listing and
zero available patches. The individual earlier command/reason was not recovered.

## Proposed local runner correction

Before transferring OpenBSD sources, prepare an owner-only directory on the
guest's persistent `/home` filesystem. Preserve the candidate path layout with
a directory alias at the candidates' common prefix. Never replace an existing
guest path. Reject broad, recursive or volatile prefixes; quote path arguments
literally. Require at least 4 GiB available before transfer and record only
fixed topology labels and numeric capacity in `vm.guest_workspace`.

The alias changes guest storage placement. Tracked source files remain regular
files, with the existing digest, confinement and symlink guards. The rotated
disposable guest has no host filesystem mount. Source transfer, patching/reboot,
test/case inventories, teardown and baseline-image verification remain required.
CPU, RAM, the 32-MiB evidence cap and the 3600/4500-second test deadlines remain
unchanged. FreeBSD retains its existing local placement.

## Focused validation and limits

A synthetic placement check in the disposable OpenBSD guest passed with
115,355,996,160 bytes available on `/home`. It verified the private directory's
root ownership and 0700 permissions, source digest checking through the alias,
and rejection of an individually symlinked tracked file. Only a public synthetic
fixture was written; this supplies placement evidence, not full product acceptance.
Regression tests cover literal path quoting, prefix rejection, command errors,
malformed or insufficient capacity and strict receipt/redaction fields.

The old-layout SDK test/build diagnostic was intentionally stopped after the
capacity finding and successful placement check. Its interrupted outcome is
not a product failure, a reproduced original cause or a passing SDK result.
Private output stays inside the disposable VM; cleanup and unchanged-baseline
verification are required. A fresh full checkpoint must use reviewed sources
containing this runner correction and retain independently verified evidence.

The [previous checkpoint](M1-local-native-status-2026-10-08.md) preserves its
verified FreeBSD result and unqualified OpenBSD result. The
[refreshed artifact review](https://github.com/gonz0w/bsdcloud-conformance/pull/108)
is separate. Final client/fuzz/native/report acceptance remains open. AWS reference
comparison must be revisited before M1 closure; dedicated native AMD64 performance
remains deferred. This change makes no M1/C1/C2 or measured-performance claim.
