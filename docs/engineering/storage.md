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

## Retain test logs

Under [the owner's bounded decision](https://github.com/gonz0w/aervium-core/issues/468),
[the test runner](../../tools/run_retained.py) applies the
[log limits](../../retention.toml) before each selected command. It uses
Python 3.11+ on a local POSIX filesystem, the existing storage guard and
`tools/retention.py` from Agent Temper
`d1386e39e68af5f192d9fe94371d391e45648ef2`
under the retained [BSD license](../../.agent-temper/LICENSE).

Each component's Make test target captures its Python suite. Console also
captures its Go tests, race checks and each fuzz target. Core and Conformance
record one result per Go quality or focused invocation. Core separates the
backup fixture and Go recovery tests. The full aggregate still runs the
original three module gates. Direct scripts, builds, standalone schema checks
and native smoke workflows remain under their own controls.

Keep the last two completed results per suite, host platform and
architecture across checkouts for the same account. Inside
`$HOME/.temper-test-logs-v1/aervium-core`, each group has a private
directory with a compact `cycles.json` report and individual logs. A failure
counts as completed and stays on hold. Interrupted runs stay on hold without
advancing the window. After each result the runner previews eligible logs
and removes only verified, newly managed, unheld logs outside the window.
It prints a receipt with the retired IDs and measured bytes.

The 512 MiB aggregate budget, 64 MiB peak estimate and 1 GiB free-space
reserve apply to the new logs. Keep the existing capacity checks for other
outputs and account for concurrent peaks separately. The runner forwards
both streams and keeps combined output up to the peak. Excess output marks
the log truncated and held. The command can still finish cleanup. Its
failure status is preserved. A runner error or truncation after a successful
command returns 125. Keep secrets out of output. Record the exact build and
command separately when a base commit alone cannot identify changed inputs.

Use a persistent private home. Stop on contention, insufficient space or
ledger drift. Signal the existing process group on cancellation and preserve
incomplete stores for authorized recovery. Inspect a group from the root
with `python3 -B tools/retention.py inspect "$STORE"`. Before another run,
record any additional protection using `retention.set_hold` with the store,
cycle ID, decision and reason. Only an authorized owner may release a hold.
Preserve existing worktrees, Git history, OS media, caches, backing disks
and required evidence. Existing execution and publication holds still apply.

Check wiring with the disposable Make fixtures and runner tests in
`tools/tests/test_make_retention.py` and `tools/tests/test_run_retained.py`.
Verify each real entry point under its required gate before reporting
operational acceptance. Recheck after an entry point or dependency changes.

Before the first two-cycle run on a bound three-cycle store, coordinate
all checkouts and stop new admissions for that suite. Confirm holds first.
With owner approval and an idle group, run
`python3 -B tools/run_retained.py --migrate SUITE` with the exact Make suite
name under its normal account on the original host OS and architecture.
Keep the receipt. This verifies limits, log contents, group and ledger
under lock, updates the window and retires only expired unheld logs
against a matching plan. A repeat rechecks the current state.
Stop on refusal, partial removal or an unexpected writer. Preserve the
ledger and all holds. Never edit the ledger or switch homes to avoid
a refusal. Keep the compatible runner when rolling back other changes.
Retired log detail cannot be restored from a digest.

### Existing private CI store

Stop new admissions and confirm the runner is offline and the suite is idle.
Use the owner's normal account and unchanged home. The selector accepts only
the project's existing private CI store under the OS account home. It cannot
select a caller-supplied path or create a missing store.

1. Run `python3 -B tools/run_retained.py --preview-ci SUITE` for the exact suite.
   Compare the policy, eligible IDs and holds with the authorized transition.
2. Apply only that preview with `python3 -B tools/run_retained.py --migrate-ci SUITE PLAN`.
   Use its plan digest. Preserve the receipt and verify every report and hold.

Stop on drift or partial retirement. Reconcile the actual state and obtain
a fresh preview before any further action. The ordinary suite command and
development migration stay unchanged.
