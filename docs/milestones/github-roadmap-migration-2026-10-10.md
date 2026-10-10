# GitHub roadmap migration verification — 2026-10-10

This is a one-time migration audit, not a live progress queue. Use the
[Project](https://github.com/users/gonz0w/projects/4), [index](github-roadmap-index.md)
and [workflow](../engineering/github-workflow.md) for subsequent work.

## Scope and evidence decisions

All three repositories, AGENTS/CONTRIBUTING, roadmap/program/dependency map,
M0 closure, M1/M2 PRD/EDD/Test Designs/contracts/ADRs, candidate receipts and
existing GitHub issues/milestones/PRs were inspected. Arxwall's workflow/index/forms
and saved view groupings informed the structure; no firewall requirements or
milestone renumbering were imported. Console's existing uncommitted drafts remain
untouched and unadopted. Core PR #101 stays open and its installed-helper candidate
is explicitly not merged evidence.

Core #1 is reused as the M1 acceptance umbrella. Historical bodies and their
failed/skipped/candidate-specific limitations are retained in issue disclosures.
All 41 pre-existing closed outcomes have linked maintainer-merged implementation
or adoption reviews. Four new closed M0 evidence outcomes are supported by the
three bootstrap merges and dated closure receipt, including unavailable private
security controls. No M1/M2 release/native/runtime acceptance gate was newly closed.

## Migration inventory

| Repository | Existing issues retained | Issues added | Total |
| --- | --- | --- | --- |
| Core | 29 | 48 | 77 |
| Console | 2 | 13 | 15 |
| Conformance | 19 | 20 | 39 |

The resulting inventory is 131 issues: 86 open and 45 closed scoped outcomes.
There are 51 matching undated milestones: 6 retained and 45 added; historical M0
remains closed in each repository and M1–M16 remain open. The private shared
Project contains the 131 issue items across the three private repositories.

## Read-back verification

Remote read-back passed on 2026-10-10T21:52:05.500179+00:00.

| Verified property | Result |
| --- | --- |
| Issues / Project items | 131 / 131, unique content and markers |
| Issue states | 86 open / 45 closed scoped outcomes |
| Matching milestones | 51; no due dates; only historical M0 closed |
| Native parent links | 114, including cross-repository sub-issues |
| Native blocked-by edges | 163; acyclic planned graph; Ready blockers closed |
| Status / Phase / Priority | Exact options and values match labels/milestones |
| Saved views | All five filters, layouts and groupings verified |
| Privacy | Shared Project and all three repositories private |
| History / useful labels | Original issue bodies and repository label catalog preserved |

The audit checks exact counts/states; one status label and canonical priority per
issue; preservation of useful labels and original histories; six active body
sections; milestone/Phase agreement and no due dates; native parent and blocked-by
edges; unique issue markers/Project content; Ready work without open blockers;
all Status/Phase/Priority options and item values; five saved view filters/layouts
and grouping; three linked private repositories and private Project visibility.

GitHub's built-in auto-add-sub-issues setting is retained. Status/merge/close
automations are disabled; manual field/label synchronization is documented. No
Actions workflow, paid automation, external synchronization service or runtime
dependency is added.

## Recovery and idempotency

Ignored local operator audit directory:
`/Users/cam/DEV/FWS/.tools/github-roadmap-migration-20261010/`.
It contains before snapshots, reviewed desired plan, deterministic issue markers,
resolved IDs, mutation journal and final read-back receipts. It contains no tokens
or private key material. Existing issue/milestone IDs are preserved. Creation
recovery searches current remote markers/IDs after unknown outcomes; reconciliation
reads fields and edges before writing. Native sub-issue auto-add caused
content-already-exists responses during item population; recovery uses direct
issue-to-Project associations as well as Project read-back to reuse content IDs,
then assigns fields with serial GraphQL mutations, without
recreating issues or duplicating Project items. Re-running discovery must not create another
Project, milestone or issue. This audit is not a synchronization daemon.

## Repository verification and next work

Required `make check lint test secrets` passed for Core (68 foundation tests),
Console (16) and Conformance (65). Initial Conformance execution hit sandbox
loopback-port denial; unchanged regressions passed with disposable local fixtures
allowed. Initial Core check detected this receipt's missing draft link target,
which was added before the passing run. Forms use the existing pinned YAML
validator; no dependency is added. Template changes conservatively trigger existing
full CI; final PR-head CI is tracked on the review PRs, not inferred from foundation
checks. No product or native qualification run is claimed by these docs checks.

Signed DCO/Conventional Commit review PRs remain open for the sole maintainer.
Next independent Ready work is exact M2 schema/typed-payload format admission and
repository-specific Python advisory reachability research. Live identity custody
waits for installed-helper issue #100 / PR #101 review. Personal preview testing,
M1 final release and deferred AWS/performance acceptance remain open.
