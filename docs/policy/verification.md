# Verification policy

This module owns required checks, actual evidence and separate review. It applies to this repository under
[PROJECT.md](../../PROJECT.md). Owner and change authority: Cam (@gonz0w), through
the existing issue, policy-decision and review process. Its canonical path is
`docs/policy/verification.md`; local bytes are bound by the containing consumer
revision. The sole selection record, [policy.toml](../../policy.toml), records
prerequisites and declared conflicts. Compatible local obligations apply together.

Source: the former PROJECT.md sections retained below; this extraction
changes their home, not their requirements. Commands and inline repository paths
remain relative to the repository root.

Verification: Review the affected contracts, links, examples and acceptance against actual permitted evidence.

## Verification and review

Under the [execution policy](execution.md#current-execution-boundary), foundation checks remain
`make check lint test secrets` plus the existing required CI selection. Unknown paths conservatively select full Go quality; this bundle does not waive that selection. Required `repo-hygiene`, `dco`, `pr-title`, signatures and resolved conversations remain. Source/host/cross-build checks cannot close native acceptance.

Follow existing behavior-first/regression and PRD/EDD/Test Design obligations
where they apply. Prose changes use source, link, policy and reader checks; do not
invent red/green runtime history. Preserve final required checks and conservative
fallbacks. Record passed, failed, skipped, unavailable and not-applicable results
separately. A stored recipe or component merge is not native, browser, hardware,
performance, operational or release acceptance.

On 2026-10-24 the owner approved lasting bounded read-only agent reviews of
accepted work. The lead may assign a finite source/policy/evidence inspection to
a separate agent and record the reviewer, exact candidate, scope, findings and
resolution. This replaces any previous blanket no-agent rule for that review
scope only. The later [Codex routing selection](model-routing.md) extends this allowance only to bounded
implementation delegation; candidate/native execution, other-resource control
and merging retain their existing gates. Self-review remains self-review;
an agent review is not an independent human approval or a GitHub approving review.

## Manual policy selection inspection

The unchanged optional helper and its rights/source record are retained in
[tools/temper/SOURCE.md](../../tools/temper/SOURCE.md). Use its manual command only
on a permitted executor under the [execution policy](execution.md#current-execution-boundary),
after confirming the owning issue permits the check. Required new-check adoption evidence includes valid
selection and meaningful rejected-selection/failure cases on that permitted
executor before relying on it. The helper is not connected to CI and does not
replace existing gates. Its output establishes structural selections only; it
does not establish semantic compatibility, approval, runtime routing, execution
authority or acceptance. Missing execution remains blocked/not run.
