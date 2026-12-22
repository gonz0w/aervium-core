# Bounded development output

The reviewed Agent Temper storage guard at revision
`1c9e9fb7e5e1152691dbc669d5f7222a7c0c377d` is copied into
`tools/storage_guard.py` under BSD-3-Clause, separately from the pinned method
bundle. No bundle inventory, execution authority or CI admission is changed.

## Prepared enforcement paths

The root cache attachment helper checks the complete product cache namespace,
including all component profiles, before attachment and existing-link reuse.
Aervium also counts its preserved legacy Core namespace when present.
Only the inactive namespace may be absent. Unreadable or redirected roots
stop both attachment and reuse.

The 20 GB cache budget includes 2 GB of headroom for peak use. The guard
uses decimal bytes. After the peak, 10% of filesystem capacity must remain
free, up to a maximum reserve of 200 GB. A 2 TB host needs 200 GB free and a
40 GB BSD guest needs 4 GB free.

The root Go bootstrap checks its resolved cache before downloading or
extracting the toolchain. The root wrapper checks before invoking Go and sends
capacity diagnostics to standard error so callers can parse Go version and JSON
output. Each check measures current use. Concurrent jobs need combined peak
accounting. External VMs, native commands, nested direct invocations and other
scripts may require separate checks.

Root `make check` rejects oversized files and disk images in the current Git
tree and staged changes, including nested components. The default blob cap is
10 MiB. Genuine assets need an exact reviewed exception. The guard reads Git
objects, leaving unstaged files and earlier history outside its scope. The
existing aggregate recipes include this check once the change is integrated.

## Retention and cleanup

Keep source, small reproducers and compact command and result records.
Protect verified OS inputs, VM backing chains, pinned tools and evidence
for active work, releases, recovery and unresolved failures. Clean up only
disposable run outputs once diagnosis is complete. A failed capacity check
stops new output. It leaves existing caches and data intact.

Include external task directories, downloads and runner caches in each work
item's budget. At handoff record retained purpose and bytes, host free space
and the cleanup trigger. Larger images need an explicitly reviewed budget.
Shared blocks may be counted more than once, so allocated bytes can exceed
the space a cleanup would reclaim.

## Acceptance boundary

Source checks with tiny fixtures establish local behavior only. Live
enforcement still requires admission of the exact source and full combined
checks. Runner, platform and native execution restrictions remain in effect.
