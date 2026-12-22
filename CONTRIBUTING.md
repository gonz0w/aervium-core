# Contributing to Aervium

Use one checkout, one root hook and one pull request for a coherent change.
[Core](README.md), [Console](console/CONTRIBUTING.md) and
[Conformance](conformance/CONTRIBUTING.md) keep separate Go modules and
component checks.

## Before opening code changes

1. Read the [repository instructions](AGENTS.md), [project policy](PROJECT.md)
   and the policies of affected components. The pinned [Agent Temper method](.agent-temper/METHOD.md)
   applies with local Codex routing. Its optional GitHub and strict-test-first
   profiles remain inactive. Use the [existing GitHub workflow](docs/engineering/github-workflow.md).
2. Inspect open pull requests, unblocked Ready issues and the
   [roadmap](docs/milestones/github-roadmap-index.md). Reuse existing issues
   and respect dependencies. Associate non-trivial work with an issue before
   editing. Check the active milestone and relevant architecture decisions.
3. For new behavior, confirm the product requirements, engineering design
   and test design are approved, or work within an approved spike. Follow
   the [document lifecycle](docs/process/document-lifecycle.md). Research
   stays within its approved scope until adopted through design review.
4. [Prepare the checkout and install the root hook](docs/engineering/development.md).
   Install hooks only from the repository root.

## Make and verify the change

- Add a regression test for every fix. If a test is impossible, explain why
  in the PR. Cover supported behavior against the active test design.
- Follow the [dependency policy](docs/engineering/dependency-policy.md).
  Justify runtime additions. Record an [architecture decision](docs/adr/README.md)
  when a dependency changes architecture or operations.
- Update the guides and compatibility tables with the behavior they describe.
  Follow the [documentation standard](.agent-temper/docs/reference/documentation.md).
  Check commands, expected results, recovery, links and rendered pages.
  Keep GitHub notes in [configuration.md](.github/configuration.md). GitHub
  displays a README inside `.github/` ahead of the product README.
- Run focused checks as you work. From the root, run `make monorepo-source`
  with prepared tools. The root hook runs `make monorepo-precommit`.
  Root Go tests skip both child modules.
- Follow [verification policy](docs/policy/verification.md) and the
  [check guide](docs/engineering/local-ci.md) on the final candidate. The
  full route, `make monorepo-full`, runs products and subprocess fixtures.
  Follow the [execution policy](docs/policy/execution.md#current-execution-boundary)
  for executor approval, native coverage and publication limits. Local checks
  and historical receipts cannot authorize publication, native work or merge.
  Leave AWS comparison and dedicated AMD64 performance setup and runs deferred.

## Pull requests

1. Use a short-lived branch. Group related approved work, integration and
   failure tests, documentation and evidence. Split at repository boundaries,
   design approvals, independently risky changes or actual blockers. Keep
   unrelated work separate.
2. Sign commits and include Developer Certificate of Origin (DCO) sign-off
   with `git commit -S -s`. Use a Conventional Commit summary for commits
   and the PR title. The title becomes the default squash summary.
3. Complete the [PR template](.github/PULL_REQUEST_TEMPLATE.md). Explain
   the problem, result, tests, compatibility, security, migration, rollback
   and documentation. Map evidence to each issue. Preserve exact revisions,
   historical tracker links, failures and skipped checks. Keep the CI
   selection rules and required gates intact.
4. Leave the PR open for @gonz0w to review and merge. Preserve contributor
   and final-author DCO trailers in the signed squash commit.

## Issue-driven pickup and evidence

At pickup, PR opening, validation and closure, manually synchronize one
workflow status label, priority and milestone with Project Status, Phase and
Priority. Use fully qualified `Refs` for broader work and `Closes` only for
issues whose criteria are all met. A component merge leaves outstanding
native, integration, browser, performance and release requirements open.
