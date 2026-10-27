# AGENTS.md

Current execution boundary: follow PROJECT.md. All repository checks, hooks,
tests, builds, scanners, formatters and content/document validators run only on
an admitted appropriate BSD executor. Mac/Linux are limited to trusted source
coordination and read-only source review. Prior adoption exceptions are expired;
listed commands do not authorize their execution on this host.

Read the pinned [Agent Temper method](.agent-temper/METHOD.md),
[local project policy](PROJECT.md) and the selected owning work item first.
Apply the Codex routing profile selected in PROJECT.md. Product/platform rules below are local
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
8. Run repository checks only on an admitted appropriate BSD executor before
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

Apply the selected `.agent-temper/profiles/codex.md` through PROJECT.md. When
useful, assign bounded read-only inspection to `temper_workflow`, difficult
read-only analysis to `temper_analyst`, and separate final review to
`temper_reviewer`. Assign accepted bounded implementation to
`temper_implementer` with explicit nonoverlapping file ownership and only
authorized checks. The owner-approved selection in PROJECT.md records this
replacement of the earlier read-only-only delegation limit.
Supply the owning item, applicable policy, source, acceptance, inputs, boundaries
and checks. Follow recorded fallback/resource limits; the lead verifies evidence
and owns tracker writes and integration. No role may bypass existing execution,
review, access or consequential-action gates.

## Terra product role

Under the routing policy in PROJECT.md, assign accepted bounded product
documentation, visual inspection, explicitly authorized browser tasks and small
specified UI fixes to `temper_product`. Keep existing role assignments and all
local execution/risk/review limits. The lead may select the recorded Sol
implementer fallback explicitly; missing tools or authority remain blockers.
