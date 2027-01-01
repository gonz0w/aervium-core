# Combined local verification

First [prepare all three components](development.md#prepare-the-tools).
Run the repository aggregates from the combined root, in order Core → Console →
Conformance. Already prepared, pinned component tools are required; aggregates
never install them or attach a cache implicitly.

| Command at root | Work |
| --- | --- |
| `make monorepo-source` | All three `check lint secrets`; no product tests |
| `make monorepo-precommit` | All three `check secrets`; authoritative root hook |
| `make monorepo-full` | Core full foundation + Go quality, Console full foundation including Go, Conformance full foundation + Go quality |

Each component keeps its own working directory and `.tools`. Any failure stops
aggregate success; later components are not run after an earlier failure. Install
hooks only using root `make hooks`; component `make hooks` refuses safely. Every
Actionlint invocation names its own config and three exact workflow files, with
that component's pinned ShellCheck on PATH.

All three components pin [ShellCheck 0.12.0](https://github.com/koalaman/shellcheck/releases/tag/v0.12.0).
On macOS 27.4 build 26D5036l, the verified 0.11.0 Darwin ARM64 executable
was killed at launch by OS execution policy, including on a fresh extraction.
After updating an existing checkout, rerun the component tool preparation
above to refresh the cached binaries. Verify each component with
`.tools/bin/shellcheck --version` from its own directory and run
`make monorepo-source` at the root. Keep the archive checks and OS
protections in place.

The root cache helper accepts an explicit `core`, `console` or `conformance`
selector under the Core repository identity. Core retains its same-repository
legacy alias; children have distinct destination namespaces and no sibling
fallback. Cache attachment is explicit setup, never check success or executor
admission. Never spoof `GITHUB_REPOSITORY` or link mutable sibling caches.

The full root workflow runs `make monorepo-full` without profile narrowing. The
closed root allowlist or the isolated pair below selects `make monorepo-source`, with
exact source verification before and after. Component-prefixed docs/imports,
unknown or mixed paths, deletions and mode changes remain full or fail closed.
Nested workflows/Dependabot/templates remain inert. Existing focused helpers are
available only for explicitly selected local iteration, not combined acceptance.

The root `repo-hygiene` job allows 55 minutes for local verification, including
tool setup and all three components. Hosted bootstrap retains its 10-minute
limit. The separate `pr-title` and `dco` jobs each retain five minutes.

The [#400 run](https://github.com/gonz0w/aervium-core/actions/runs/49149532656)
and [#408 run](https://github.com/gonz0w/aervium-core/actions/runs/49178843658)
finished hygiene in 39m12s and 42m18s. In the
[#409 run](https://github.com/gonz0w/aervium-core/actions/runs/49200135894/job/151355532954),
the same 139 Conformance cases ran in 14 race batches. All batches passed,
but the last fuzz target finished 45m09s after job start. GitHub cancelled
the job before the final builds could finish. The extra ten minutes cover
variation across the combined run. The 30-minute race batch deadlines, fuzz
durations, cross-build targets and component order are unchanged.

The full route executes product, fixture, Go/security/network and cross-build
work and requires executor admission. Native qualification separately needs
the exact repository commit, component prefix/tree and consistent transfers
and inventories before cutover. Cross-builds and historical receipts cannot
supply that evidence.

## Isolated documentation run

This is a proposed procedure. Leave `AERVIUM_DOCS_TARGET` absent outside
an approved run. The variable selects a route. It cannot establish trust,
grant access or move an existing queued job.

1. After separate integration of the workflow, review the updated PR against
   current main. Verify exact base, head, expected merge tree, workflow and
   scripts, both changed documents and independent approval. Preserve all
   required contexts. Obtain owner and Core lead admission for the host,
   caches, runner identity, publisher, one run and its cleanup window.
2. Keep the runner offline. Check that it has only the three platform labels
   and `aervium-docs-pair`. Verify the pinned tools in the three separate caches.
   Require a clean workspace and no competing jobs. Do not relabel a shared
   runner. Record prior controls and stop if another binding is present.
3. Bind the repository variable to `pr-<number>-<full-base-sha>-<full-head-sha>`
   for one new pull request event. Confirm the actual ordered merge parents,
   expected tree, job labels, attempt one and the complete eligible queue before
   starting the listener. No rerun, push or manual event qualifies.
4. Limit the listener externally to 20 minutes with two minutes for cleanup.
   Hygiene has ten minutes and title and DCO have five each. Stop on drift,
   unexpected jobs or expiry. Verify both source checks around
   `make monorepo-source`, the title and sign-offs, and actual Actions results.
   Never substitute local results for required checks.
5. On every exit stop only the owned listener, verify offline and nonbusy
   state, and remove only the unchanged binding. Verify the queue and controls
   again. Record failures and cleanup in the issue. A new attempt requires
   fresh admission. Keep the full execution route and native holds intact.

## Pre-consolidation CI routing (historical reference)

The retained guidance below describes the earlier repository-local workflow.
Its profile-selection and manual dispatch descriptions do not narrow the
combined full route above. Existing module-local focused helpers remain local.

Routine Actions jobs run on the maintainer's macOS ARM64 machine with labels
`self-hosted`, `macOS`, `ARM64`, `aervium-local`. Existing runners also retain the legacy `bsdcloud-local` label during the rename transition. GitHub still owns the checks:
`repo-hygiene`, `dco`, `pr-title` remain required, with signed commits and
maintainer review/merge. PR jobs accept owner-authored branches in this private
repository. Bot, fork and other contributor candidates require maintainer review
and an owner-authored branch before source checkout on this account. A fixed
metadata guard fails the required jobs before checkout; it never turns an
untrusted candidate into a passing skipped status.
There is no automatic hosted fallback. An offline Mac leaves checks queued;
it does not permit merging without checks.

Every PR runs repository structure, workflow/shell lint, foundation regressions
and secret scans. Selection happens inside the required `repo-hygiene` job;
there are no workflow path filters or passing skipped required statuses.

## Focused PR verification

Core and Conformance select one of three profiles:

- **Foundation:** added/modified top-level Markdown/license and Markdown/JSON
  under docs only.
- **Focused:** reviewed leaf Conformance helpers and their tests, optionally
  with matching IAM/role workflow wiring; or Core component test-only changes.
- **Full:** shared security/validation/transport/state code, module/tool/workflow
  changes, new unregistered helpers, fuzz-test changes in Core, unknown paths,
  deletion/rename, empty/malformed diff or failed comparison. Shared workflow
  wiring by itself also selects full. A mixed change takes the strongest gate.

Both Go profiles check formatting, locked modules, whole-repository build/vet,
staticcheck, govulncheck and gosec. Conformance also verifies pinned SDK signing
vectors. The focused Conformance lane runs all ordinary tests once (a relatively
cheap cross-helper regression check), then race-tests affected helper fixtures,
their declared dependents and common error/success envelopes, field, mutation,
fixture-security and SDK regressions. Core test-only changes run ordinary/race
tests in all affected component packages. It never relies on the Go test cache
for passing test evidence (`-count=1`).

`tools/ci-profile.py` contains the reviewed helper/dependency inventory. Multiple
helper changes union their race tests. Missing/empty fixtures fail back to full;
new helpers need registration in a full-validated change. Source test declarations
supply exact anchored names, including all subtests and fuzz seeds in the selected
fixtures. The race lane verifies those names against the compiled Go test
inventory before running; absent compiled tests fail the job. Conditional test
fixtures select full. New shared dependencies require updating that inventory or retaining
full validation. A focused pass is PR regression evidence, not milestone or native
acceptance.

For local iteration, list the affected paths explicitly, for example:

```sh
# Conformance
make check lint test secrets
make go-focused FILES='internal/probe/user_pagination.go internal/probe/user_pagination_test.go'
# Core (test-only)
make go-focused FILES='internal/identity/user_name_bounds_test.go'
```

Include every affected source/test path; unsupported selections exit with an
error instructing you to use `make go-quality`. Explicit local paths do not
control CI: CI derives the full PR diff from the base/head commits. Run the
focused lane locally while developing. When CI runs full quality on the same
commit, do not repeat the full local suite unless a failure or unresolved risk
requires it. Feature changes still need one relevant public API integration run;
repeat under race or run other operator suites when the change warrants them.
Record actual checks and their exact candidate revisions in the PR.

## Full checkpoints

`make go-quality` and a manual `Repository foundation` dispatch retain complete
ordinary/race tests, bounded fuzzing, security checks and all BSD cross-builds.
Use a manual dispatch on the intended commit/branch for an explicit full checkpoint,
and verify the run's SHA before citing it. Full validation also happens automatically
on the risk-sensitive changes listed above, between milestones when necessary.

Before a major milestone/release candidate is accepted, choose the exact reviewed
Core/Conformance pair and run full quality, all applicable public/operator
integration suites, native BSD verification and the extended fuzz checkpoint.
Batch these checks at those boundaries; historical evidence does not transfer to
new revisions. AWS reference and dedicated AMD64 performance remain deferred.

Each push to main runs the [signed integration audit](../policy/verification.md#main-integration).
Repository foundation runs on pull requests and explicit full dispatches only.
Console retains foundation checks until its product milestone adds an approved
test plan. Dependency review remains conditional on the existing
API capability setting and uses the local runner when enabled.

## Runner operations

**Historical example from before consolidation.** This procedure starts listeners for all three original registrations.
Do not use it to start a single combined runner.

These are personal-account repositories, so each has a separate runner
registration. The shared management script lives in the sibling Core checkout:

```sh
cd ../aervium-core
python3 tools/local-runner.py install
python3 tools/local-runner.py start
python3 tools/local-runner.py status
python3 tools/local-runner.py stop
```

Installation verifies the official macOS ARM64 runner 2.337.0 archive against
its fixed SHA-256, requires Python exactly matching `.python-version`, and uses
the existing `gh` owner login to obtain one-hour registration tokens privately.
It never prints tokens. GitHub runner automatic updates remain enabled. State,
credentials, logs and checkouts stay in ignored `.tools/local-runners/` with
owner-only setup permissions. Start uses background listeners without installing
system services or changing login items. Start again after a reboot; keep the Mac
awake and network-connected during checks. Stop after current jobs finish.
The registered runner's Settings → Actions → Runners page shows connectivity.

Only trusted private repository code should run under this maintainer account.
Runner processes do not inherit host AWS/GitHub credential environment variables
or the SSH agent socket. This is not an OS sandbox: a dedicated OS account or
machine is the later isolation option if additional contributors join.

Each checkout is cleaned normally. A `.tools` symlink attaches a repository,
OS, architecture and Python-version scoped cache under `RUNNER_TOOL_CACHE`;
checkout cleanup removes the link, preserving the external cache. Existing
bootstraps still verify tool/archive pins and module locks. No GitHub cache
storage is used. Native evidence uses separate disposable guests and verified
tracked-source archives; the local cache never becomes a product artifact.

## BSD and release checkpoints

Use Core's `tools/local-bsd.py` for deliberate local BSD checkpoints. Local
FreeBSD 15.1 uses builder 2.2.8 and requires a ZFS root. The
[hosted workflow](ci-cd.md#gate-d--native-bsd-runtime-smoke) uses builder 2.2.9
with the explicit `15.1-zfs` release. Local FreeBSD and OpenBSD 7.9 amd64
images have fixed compressed and expanded digests. The launcher boots QEMU snapshots,
forwards SSH only to loopback, rotates the public builder bootstrap key, and
reuses exact-source verification, native patch/reboot, package/tool hashes,
strict test/case inventories and sanitized reports. On ARM, AMD64 uses TCG
software emulation and cannot satisfy dedicated performance acceptance. Local guests
use four vCPUs and 4096 MiB, matching the pinned Go wrapper's four workers.
The launcher and local report share `LOCAL_VM_PROFILE` so recorded resources
match the actual VM. Budget at least those resources for a checkpoint; run
the OS lanes sequentially to avoid host contention. Start in the combined
repository root. For paired runs set `PREVIOUS_CORE` to the absolute path of
a separate clean, reviewed [earlier Core checkout](../testing/native-bsd-identity.md#reproducible-inputs-and-evidence).
Use the selected candidate's `conformance/` directory.

```sh
python3 tools/local-bsd.py boot-check --os FreeBSD
python3 tools/local-bsd.py boot-check --os OpenBSD
python3 tools/local-bsd.py run --os FreeBSD \
  --conformance ./conformance --previous-core "${PREVIOUS_CORE:?Set PREVIOUS_CORE first}"
python3 tools/local-bsd.py run --os OpenBSD \
  --conformance ./conformance --previous-core "${PREVIOUS_CORE:?Set PREVIOUS_CORE first}"
```

Run OS checkpoints sequentially and keep all candidate checkouts unchanged until
each run finishes. Prerequisites are QEMU (`qemu-system-x86_64`), zstd, OpenSSH and Python. Images
are downloaded once and checksum-verified on reuse; fresh snapshot changes are
discarded after each attempt. Review only `.tools/native-report/<os>.json`.
A FreeBSD boot check uses the private SSH configuration to verify that exactly
one root mount exists and its filesystem is ZFS. A full FreeBSD run checks
before source transfer and again after the patched reboot. If either check
fails, stop and review the image pin and mount evidence. Keep the ZFS requirement.
A boot check alone supplies no product acceptance. A failing full attempt
removes any old report for that OS; a new report is published only after native
checks, VM teardown and unchanged-baseline verification. Keep private logs,
keys and caches out of issues, PRs and artifacts. Run exact final candidates
before making final acceptance claims. Batch native/fuzz checkpoints at meaningful
code or release boundaries; documentation-only evidence PRs need no new VM run.
Existing local ten-minute release fuzz procedures remain unchanged.

Local TCG component tests have an explicit one-hour Go package deadline and a
75-minute outer command deadline, inside the existing four-hour guest deadline.
The native hardware lane keeps its ten-minute Go package and 30-minute command
deadlines. Reports record the selected profile, which the host checks before
publication. Every declared test still runs; API/cleanup deadlines, fuzz workers
and mutation durations, CLI isolation/30-minute deadline and performance gates
retain their existing bounds. Run the real-expiry CLI lab by itself after native
and fuzz work completes to avoid competing for host resources.

If a local guest command fails, `.tools/native-failures/<os>.json` may preserve
its category, exit/deadline classification, terminal test counts and validated
top-level failure names. It contains no command arguments, subtest names, raw
assertions, responses or credentials. A new attempt removes stale success and
failure receipts; diagnostics cannot serve as acceptance evidence. The
[2026-10-07 timeout investigation](../testing/local-native-budgets-2026-10-07.md)
records why this profile is needed and keeps the interrupted attempt unqualified.
The separate [race health-test investigation](../testing/local-health-deadline-2026-10-07.md)
records a later failed race case, isolated repetitions and the bounded slow-TLS
test-helper regression; none substitutes for a complete native checkpoint.

Hosted BSD workflows remain an optional fallback with a required boolean
`allow_hosted` input defaulting to false. A dispatch without `allow_hosted=true`
skips both hosted jobs. Deliberately opting in spends GitHub Actions minutes;
no hosted run is part of ordinary PR/main verification. Hosted report retention
remains 30 days and exact-file-only. AWS reference and dedicated AMD64 performance
remain deferred; the migration does not close any product release gate.

Rollback is a reviewed workflow change restoring the hosted runner labels and
Python setup step. Existing protections remain in force; do not bypass statuses
or automatically increase the Actions budget.

Sanitized native reports retain all terminal outcomes within a 32-MiB envelope.
Oversized, malformed or non-object reports fail closed; source/profile checks
and credential-like label guards still apply. The [capacity investigation](../testing/local-native-cpu-capacity-2026-10-07.md)
records the interrupted expanded SDK inventory and the paired fixture correction.

## Dependency bot handoff

Dependabot continues proposing updates. Its PRs fail the maintainer trust guard
before checkout on this account. Review the exact diff and upstream compatibility
changes, carry approved changes and coordinated evidence pins into a signed
owner-authored PR, run the selected required checks, then close the superseded bot
PR with a replacement link. Do not allow bot-authored code to bypass the guard.
The [October 8 dependency review](dependency-updates-2026-10-08.md) records the
first such handoff. A replacement PR remains subject to maintainer review/merge.

## Standing hosted source proposal

Under [#319](https://github.com/gonz0w/aervium-core/issues/319), this change
is dormant until the owner and Core lead approve standing source execution.
The transition PR itself changes the verifier and cannot qualify itself.
Keep the three previous temporary selectors absent. After approval set repository
variable `AERVIUM_HOSTED_SOURCE` to `v1` once. Remove it to restore local routing
for future events. Never start a listener to clear earlier runs.

For a fresh owner PR to main, Ubuntu 24.04 checks title and author sign-offs,
then hygiene independently checks the current base, exact preview, unchanged
helpers and the existing closed root allowlist before any tool download.
Only that allowlist can use this standing route. Each component prepares its
own pinned tools from scratch. Hygiene runs the combined source aggregate
and routing tests within 20 minutes. Metadata jobs have five minutes each.
There is no per-PR runner registration, service or admission variable.
The explicit two-document exception remains separately controlled.

A full or unknown change stops hosted hygiene. Arrange full verification under
the existing approval procedure with standing routing disabled before a fresh
event. A manual dispatch cannot supply a PR result. Do not retry automatically.
The signed integration audit on main records the PR and real check IDs even
when the PR routing variable is absent. Disabling hosted PR routing leaves this
read-only audit enabled. Dependency review, release and native holds remain
separate. The new concurrency namespace keeps old pending groups
separate. Never use a revert that restores a colliding group while work waits.

Before rollout, verify an allowed cold-cache PR, changed verifier, stale base,
component and mixed-path refusals, failed preparation, metadata failures and
the signed squash audit. Compare pending run IDs and required app 15368 before
and after. Preserve failure evidence and stop on any unexpected assignment.
