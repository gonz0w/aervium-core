# Integration and action authority

Root [project policy](../../../PROJECT.md) governs the combined repository. Core commands run at repository root; Console and Conformance commands run
in `console/` and `conformance/`. Root aggregate commands cover all three;
component-local commands do not establish combined acceptance.

This module owns signing, DCO, review, merge, release and consequential actions. It applies to this repository under
[PROJECT.md](../../PROJECT.md). Owner and change authority: Cam (@gonz0w), through
the existing issue, policy-decision and review process. Its canonical path is
`docs/policy/integration.md`; local bytes are bound by the containing consumer
revision. The sole selection record, [policy.toml](../../policy.toml), records
prerequisites and declared conflicts. Compatible local obligations apply together.

Source: the former PROJECT.md sections retained below; this extraction
changes their home, not their requirements. Commands and inline repository paths
remain relative to the repository root.

Verification: Review exact final source, signatures, DCO and required gates before any separately authorized integration.

## Decisions and action authority

Cam (@gonz0w) remains the owner. Agents may prepare accepted changes, choose
routine implementation/documentation details within scope, run authorized checks
and prepare signed, actual-author-DCO review candidates. Existing Conventional
Commit and PR rules remain. Use only the existing authorized signing identity;
do not create keys, trust files or alter security configuration to force a pass.

Leave PRs open for maintainer review. Current policy requires explicit maintainer
merge authorization; method adoption and review permission do not supply it.
Required checks, review findings and final source/signature/DCO verification must
be resolved before an authorized merge. Release, publication, deployment,
credentials, operational/native effects and changes outside the owning work item
retain their separate authority. The adopted method grants none of these.

If a required decision is missing or applicable rules conflict, record the
question in the owning work item, ask the owner and stop only dependent work.
Continue independent authorized work. Save the old decision, replacement, reason,
scope and authority here or in its canonical local decision record before
proceeding. Apply recorded answers in later sessions without asking again.
Compatible rules apply together; file order, a newer upstream timestamp or an
agent preference does not override them. No Temper core deviation is declared.
