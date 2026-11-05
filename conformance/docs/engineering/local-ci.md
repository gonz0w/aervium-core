# Combined local verification

Read [root CI guidance](../../../docs/engineering/local-ci.md) first.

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

The root cache helper accepts an explicit `core`, `console` or `conformance`
selector under the Core repository identity. Core retains its same-repository
legacy alias; children have distinct destination namespaces and no sibling
fallback. Cache attachment is explicit setup, never check success or executor
admission. Never spoof `GITHUB_REPOSITORY` or link mutable sibling caches.

The full root workflow runs `make monorepo-full` without profile narrowing. The
unchanged closed root docs allowlist alone selects `make monorepo-source`, with
exact source verification before and after. Component-prefixed docs/imports,
unknown or mixed paths, deletions and mode changes remain full or fail closed.
Nested workflows/Dependabot/templates remain inert. Existing focused helpers are
available only for explicitly selected local iteration, not combined acceptance.

The full route executes product, fixture, Go/security/network and cross-build
work and requires effects/executor admission. It was not run by preparing these
source adaptations. Existing required contexts, source guards, action pins,
bootstrap machinery, time/resource limits and holds remain. Full runtime and
aggregate duration are unmeasured. Native qualification separately needs exact
repository commit, component prefix/tree and consistent transfers/inventories
before cutover; cross-builds and historical receipts do not supply it.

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
  under docs; or the registered standalone Python CLI isolation runner/guest
  helper and their Python regression file. These tools do not change Go probes
  or product code; the always-run Python foundation suite covers their changes.
- **Focused:** reviewed leaf Conformance helpers and their tests, optionally
  with matching IAM/role workflow wiring; or Core component test-only changes.
- **Full:** shared security/validation/transport/state code, module/tool/workflow
  changes, new unregistered helpers, fuzz-test changes in Core, unknown paths,
  deletion/rename, empty/malformed diff or failed comparison. Shared workflow
  wiring by itself also selects full. A mixed change takes the strongest gate.

The CLI Python registration changes the shared selector and receives a full
initial validation. Later edits limited to `tools/cli-vm.py`, `tools/cli-guest.py`
and `tools/tests/test_cli_isolation.py` use foundation checks; mixed Go/shared
selector/workflow changes, unknown helpers and deletions still select full.
Live VM qualification remains a deliberate manual operator check, never an
automatic CI boot or a substitute for the actual client workflows.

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

Full Conformance race tests use `tools/go-race-full.py`: compile/list every package
with `-race`, then divide each package's complete sorted inventory into at most
four alternating batches. Every listed top-level test, fuzz target (including its
seeds) and runnable example belongs to exactly one anchored selection; an empty
package is checked once. Missing/duplicate cases or unfinished package inventories
fail closed. At most two test processes run concurrently, each using the existing
four-worker Go wrapper and `-count=1`. Results are joined for every batch even if
another fails. The log records the inventory digest, full names, counts and exits.

Each batch retains an explicit 30-minute limit; the required hygiene job retains
its 45-minute outer limit for ordinary tests, analysis, race, bounded fuzzing and
cross-builds. Ordinary tests still run as one complete `./...` invocation. This is
complete race coverage, not the focused path selector. No tests, subtests, seeds,
fuzz durations or native/release gates are removed or sampled. The accumulated
fault-oracle suite originally hit Go's ten-minute package timeout during a role-name test in
[the isolation PR's first full run](https://github.com/gonz0w/aervium-conformance/actions/runs/37560538807),
after all ordinary tests passed, and later exhausted the single-package 30-minute
budget in [the artifact update's first run](https://github.com/gonz0w/aervium-conformance/actions/runs/38743019976).
The [dated repair review](artifact-action-review-2026-10-15.md) preserves this failed
attempt and the compiled inventory. The [SDK patch review](sdk-patch-review-2026-10-15.md#initial-ci-timeout-and-smaller-batches)
records the later two-batch timeout and move to four smaller batches while
retaining two-process concurrency and complete coverage. Focused PR selection/budgets remain unchanged;
there is no hosted fallback or new workflow, service or dependency.

Before a major milestone/release candidate is accepted, choose the exact reviewed
Core/Conformance pair and run full quality, all applicable public/operator
integration suites, native BSD verification and the extended fuzz checkpoint.
Batch these checks at those boundaries; historical evidence does not transfer to
new revisions. AWS reference and dedicated AMD64 performance remain deferred.

Protected-main pushes repeat foundation checks; the selected Go lane already
passed on the PR. Console retains foundation checks until its product milestone
adds an approved test plan. Dependency review remains conditional on the existing
API capability setting and uses the local runner when enabled.

## Runner operations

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

Use Core's `tools/local-bsd.py` for deliberate local BSD checkpoints. It uses the
same reviewed FreeBSD 15.1/OpenBSD 7.9 AMD64 builder images as the earlier hosted
lane, with fixed compressed and expanded image digests. It boots QEMU snapshots,
forwards SSH only to loopback, rotates the public builder bootstrap key, and
reuses exact-source verification, native patch/reboot, package/tool hashes,
strict test/case inventories and sanitized reports. On ARM, AMD64 uses TCG
software emulation and cannot satisfy dedicated performance acceptance.

```sh
cd ../aervium-core
python3 tools/local-bsd.py boot-check --os FreeBSD
python3 tools/local-bsd.py boot-check --os OpenBSD
# Clean, exact committed candidates; earlier Core is a separate clean checkout.
python3 tools/local-bsd.py run --os FreeBSD \
  --conformance ../aervium-conformance --previous-core <clean-earlier-core>
python3 tools/local-bsd.py run --os OpenBSD \
  --conformance ../aervium-conformance --previous-core <clean-earlier-core>
```

Run OS checkpoints sequentially and keep all candidate checkouts unchanged until
each run finishes. Prerequisites are QEMU (`qemu-system-x86_64`), zstd, OpenSSH and Python. Images
are downloaded once and checksum-verified on reuse; fresh snapshot changes are
discarded after each attempt. Review only `.tools/native-report/<os>.json`.
A boot check verifies the launcher, not product acceptance. A failing attempt
removes any old report for that OS; a new report is published only after native
checks, VM teardown and unchanged-baseline verification. Keep private logs,
keys and caches out of issues, PRs and artifacts. Run exact final candidates
before making final acceptance claims. Batch native/fuzz checkpoints at meaningful
code or release boundaries; documentation-only evidence PRs need no new VM run.
Existing local ten-minute release fuzz procedures remain unchanged.

Hosted BSD workflows remain an optional fallback with a required boolean
`allow_hosted` input defaulting to false. A dispatch without `allow_hosted=true`
skips both hosted jobs. Deliberately opting in spends GitHub Actions minutes;
no hosted run is part of ordinary PR/main verification. Hosted report retention
remains 30 days and exact-file-only. AWS reference and dedicated AMD64 performance
remain deferred; the migration does not close any product release gate.

Rollback is a reviewed workflow change restoring the hosted runner labels and
Python setup step. Existing protections remain in force; do not bypass statuses
or automatically increase the Actions budget.

## Dependency bot handoff

Dependabot continues proposing updates. Its PRs fail the maintainer trust guard
before checkout on this account. Review the exact diff and upstream compatibility
changes, carry approved changes and coordinated evidence pins into a signed
owner-authored PR, run the selected required checks, then close the superseded bot
PR with a replacement link. Do not allow bot-authored code to bypass the guard.
The [October 8 dependency review](dependency-updates-2026-10-08.md) records the
first such handoff. A replacement PR remains subject to maintainer review/merge.
