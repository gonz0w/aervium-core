# AGENTS.md

Read the [repository root instructions](../AGENTS.md) and
[root project policy](../PROJECT.md) first. This component lives in `console/`;
its `policy.toml` paths resolve from this directory. Component rules add to root
requirements and grant no separate waiver, hook scope or integration authority.
Install hooks only from the repository root; use root aggregate checks for the
combined candidate.
Use the [component backlog guidance](docs/engineering/agent-tasks.md#backlog-delivery) when selecting work.

Read the pinned [Agent Temper method](.agent-temper/METHOD.md#start-here),
[local reading route](PROJECT.md#stage-specific-guidance),
and the selected owning work item first.
The Codex routing profile is selected through policy.toml under PROJECT.md. Product/platform rules remain
local extensions; the method does not choose them. Follow the existing work authority
and required gates. Recorded owner decisions persist across sessions.

Follow the canonical [execution policy](docs/policy/execution.md#current-execution-boundary)
for portable host checks, target-OS work and unchanged integration gates.

Instructions for coding agents and automated contributors.

1. Read `README.md`, `CONTRIBUTING.md`, and relevant `docs/` before editing.
2. Do not begin product implementation for a milestone without approved PRD/EDD/TDD documents.
3. Do not invent future APIs or dependencies not present in the active design.
4. Prefer FreeBSD/OpenBSD base facilities and Go standard library.
5. Do not introduce Linuxulator, Kubernetes, SPA frameworks, or large general-purpose frameworks without an accepted ADR.
6. Preserve API-first boundaries. The Console must not bypass public/Admin APIs.
7. Add tests with behavior changes; bug fixes require regression tests where possible.
8. Run repository checks before proposing completion.
9. Update documentation and compatibility matrices in the same change when behavior changes.
10. Keep changes small and coherent; do not perform unrelated cleanup.
11. Never commit secrets, credentials, private keys, generated cloud tokens, or captured customer data.
12. Treat research notes as evidence, not architecture, until adopted by an ADR/EDD.

13. Do not add a SPA framework or client-state framework without an accepted ADR.
14. Authorization/validation must remain server/API-side; HTMX is an interaction layer, not a security boundary.

## Solo-maintainer review gate

Leave pull requests open for @gonz0w to review and merge. Do not merge a PR unless
the user explicitly authorizes that PR's merge. The initial solo policy requires
PRs, signed history, required CI, and resolved conversations; independent
approving reviews become required when a distinct reviewer joins.

## Issue-driven pickup and evidence

Read [the GitHub workflow](docs/engineering/github-workflow.md) and
[stable roadmap index](docs/milestones/github-roadmap-index.md). Inspect existing
PRs and unblocked Ready issues before creating work. Reuse trackers, respect native
parent/blocker edges, and read approved requirement/design contracts before product
implementation. Research must remain bounded until adopted by reviewed design.

Manually synchronize one workflow status label, priority, milestone and Project
Status/Phase/Priority on pickup, PR opening, validation and closure. Use fully
qualified Refs for broader gates; Closes only when every specific issue criterion
is satisfied. Merged components do not close native/integration/browser/performance
or release gates. Preserve failed/skipped/historical evidence and exact revisions.

Use Conventional Commit summaries and `git commit -S -s`; preserve contributor and
final-author DCO trailers in signed canonical history. Run required repository
checks and relevant focused verification. Leave PRs open for @gonz0w review/merge.
AWS comparison and dedicated AMD64 performance remain explicitly deferred; do not
perform setup/execution on their behalf while deferred.

## Task context

Use the [local task context](docs/engineering/agent-tasks.md) for the compact shared
packet and repository command/path index. Existing instructions, required reviews
and source/native execution and acceptance gates remain authoritative.

## Model-routed delegation

Read the canonical [routing policy](docs/policy/model-routing.md), including
assignment boundaries, review separation, fallback and resource limits.

## Terra product role

Read the canonical [routing policy](docs/policy/model-routing.md), including
assignment boundaries, review separation, fallback and resource limits.

## Bounded delivery and discoveries

Follow the pinned [workflow](.agent-temper/docs/reference/workflow.md) and
[verification stopping rules](.agent-temper/docs/reference/verification.md#bound-attempts-and-stop)
with this project's selected local policies. Name the selected issues, bounded
outcome, exclusions, lead and integration acceptance in the owning work record.
Related issues may share one coherent delivery; new findings do not join it
automatically. Repair current acceptance, link genuine blockers and return
unrelated bugs or optimizations for milestone prioritization.

Respect the recorded local priority authority, WIP and execution limits; otherwise
use the workflow defaults. Recheck ownership and remaining acceptance on resumption.
Finish an accepted batch before pulling optional work. At an attempt limit or
repeated unexplained failure, preserve evidence and checkpoint/replan rather than
renewing the attempt or broadening scope. Required checks and action authority
remain binding. Preserve current branches/work and record any WIP transition;
no historical exception, new executor, role or permission is activated here.

## Artifact lifecycle

Apply the pinned [artifact lifecycle](.agent-temper/docs/reference/artifact-lifecycle.md)
guidance alongside existing local authority. Account for temporary outputs before
allocation, keep bounded compact evidence and finish owned cleanup on exit.
Generated caches, VM images and test artifacts do not belong in Git history.
This guidance grants no new destructive, credential, security or native authority.
