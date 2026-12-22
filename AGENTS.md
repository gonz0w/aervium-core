# AGENTS.md

This root governs the combined Aervium repository. Core lives at `.`, Console at
`console/`, and independent Conformance at `conformance/`. Read root instructions
first, then the affected component's `AGENTS.md` and selected project policy.
Root `policy.toml` explicitly selects both component project entrypoints;
component rules add obligations and cannot waive root gates. Keep the three Go
modules and existing API-only/black-box architecture boundaries.

Follow the canonical [execution policy](docs/policy/execution.md#current-execution-boundary)
for portable host checks, target-OS work and unchanged integration gates.

Read the pinned [Agent Temper method](.agent-temper/METHOD.md#start-here),
[local reading route](PROJECT.md#stage-specific-guidance),
and the selected owning work item first.
Apply the Codex routing profile through policy.toml under PROJECT.md. Product/platform rules below are local
extensions; the method does not choose them. Follow the existing work authority
and required gates. Recorded owner decisions persist across sessions.

Instructions for coding agents and automated contributors.

1. Read `README.md`, `CONTRIBUTING.md`, and relevant `docs/` before editing.
2. Do not begin product implementation for a milestone without approved PRD/EDD/TDD documents.
3. Do not invent future APIs or dependencies not present in the active design.
4. Prefer FreeBSD/OpenBSD base facilities and Go standard library.
5. Do not introduce Linuxulator, Kubernetes, SPA frameworks, or large general-purpose frameworks without an accepted ADR.
6. Preserve API-first boundaries. The Console must not bypass public/Admin APIs.
7. Add tests with behavior changes; bug fixes require regression tests where possible.
8. Run required repository checks under the selected execution policy before
   proposing completion; missing execution remains blocked.
9. Update documentation and compatibility matrices in the same change when behavior changes.
10. Deliver a coherent capability or integration outcome per PR. Group related
    approved components, integration/fault tests, documentation and evidence; keep
    unrelated cleanup separate.
11. Never commit secrets, credentials, private keys, generated cloud tokens, or captured customer data.
12. Treat research notes as evidence, not architecture, until adopted by an ADR/EDD.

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

Plan the complete review batch before editing. One PR may address several bounded
issues under the same acceptance gate. Continue through related implementation
and integration work within the approved scope; a completed component alone is
not the default stopping point. Split at repository boundaries, required design
admission, independently risky migrations/security changes, or an actual blocker.
Keep each issue's criteria and evidence distinct and synchronize every linked
issue manually. Carry routine guidance/status documentation with delivery work.
Use focused checks during iteration and required checks on the final candidate;
preserve conservative CI selection and release/native acceptance gates.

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

## Codex routing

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
Use the [storage limits](docs/engineering/storage.md) for component caches and external run output.
Generated caches, VM images and test artifacts do not belong in Git history.
This guidance grants no new destructive, credential, security or native authority.

## Shared backlog delivery

Follow the [central delivery standard](https://github.com/gonz0w/suite-standards/blob/4aeb70ae4d7423c4ae7d52c025f94af4fb53ff22/docs/backlog-delivery.md)
and [local owner, WIP and acceptance](docs/engineering/agent-tasks.md#backlog-delivery).
Existing design, security, native acceptance and review requirements remain in force.
