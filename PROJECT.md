# Aervium project policy

Adopt the pinned [Agent Temper method](.agent-temper/METHOD.md) as the portable development
method. The [source record](.agent-temper/SOURCE.md) identifies the immutable revision and retained
bytes. Use the adopted profiles through [policy.toml](policy.toml). Existing local verification and
GitHub practices remain local extensions; the GitHub and strict-test-first profiles remain inactive.
[README](README.md) and the linked approved milestone specifications own product scope. This policy owns development decisions and
authority; it does not replace those product contracts.

## Stage-specific guidance

Keep [policy.toml](policy.toml) as the sole declaration of selected
modules and dependencies. Directory presence does not select a module. Read the owning work record
and the [method entry](.agent-temper/METHOD.md#start-here). Follow the
[reading paths](.agent-temper/docs/reference/workflow.md#find-the-guidance-for-your-next-step)
and applicable local requirements before each action. Read any governing
prerequisites and current exceptions before relying on their scope.
Use the sections of the local rules that govern the action.

| Before this action | Local policy |
| --- | --- |
| Select or resume work | [Work authority and finite delivery](#work-authority-and-finite-delivery) |
| Resolve permissions or review | [Decisions and action authority](#decisions-and-action-authority) |
| Apply an optional role | [Model routing](docs/policy/model-routing.md) |
| Choose an executor or run a check | [execution](docs/policy/execution.md) |
| Plan or run verification | [verification](docs/policy/verification.md) |
| Review, integrate, or prepare a release | [integration and release](docs/policy/integration.md) |

## Policy composition

Adopt root [policy.toml](policy.toml) as the repository-wide module-selection record.
It explicitly selects [Console](console/PROJECT.md) and
[Conformance](conformance/PROJECT.md) project entrypoints as well as the Core/root
policy. Their component-relative manifests add local obligations; evaluate each
manifest with its own component directory as the root. No component waives root
policy. Read root instructions before affected component instructions. It selects
this PROJECT.md entry point, the retained Temper core/Codex profile and the local
policy modules. Use the [stage-specific guidance](#stage-specific-guidance) before work.
Linked local contracts retain their existing applicability. A file's presence
is not selection, and a successful structural inspection grants no authority.
The manifest is a map to canonical rules; it contains no replacement policy prose.

Cam (@gonz0w) owns policy selections and consequential changes. Local module
identity is the consumer revision containing its bytes; retained upstream source
identity remains in [.agent-temper/SOURCE.md](.agent-temper/SOURCE.md). Existing
local contracts and authority remain binding. No conflict or active exception is
declared by this extraction. Expired decisions remain labeled history below.
Use the existing issue/review process for changes, with the owner's decision where
required; an unresolved conflict stops dependent work.

The checker source/rights and approved-executor manual command are recorded in
[tools/temper/SOURCE.md](tools/temper/SOURCE.md). This selection grants no host
maintenance allowance, check waiver, retry, executor startup or CI change.

### Work authority and finite delivery

GitHub Issues and the existing shared Project are the sole live-work authority. The [local workflow](docs/engineering/github-workflow.md) records exact status/priority/phase mappings and native parent/blocker relationships. Git documents hold design, decisions, stable roadmap links and executed evidence, not a second queue.

Select accepted, bounded work before implementation. Name its owner, outcome,
non-goals, acceptance, dependencies, verification and effects. Keep the approach,
discoveries and continuation in that work record. A broad milestone or unresolved
proposal is not permission to implement. Preserve pending broader acceptance when
a component merges. Follow the [existing workflow](docs/engineering/github-workflow.md) for selection,
review, status reconciliation and completion. Method adoption does not advance
product qualification or erase failed/historical results.

### Local contracts and simplicity

Core stays at root; `console/` and `conformance/` retain their existing module
paths. Console remains an API-only client and Conformance retains independent
public API assertions. A shared repository supplies no permission to import Core
internals, bypass APIs or reuse implementation-derived expected results. The
[source layout decision](docs/program/REPOSITORY_STRATEGY.md) preserves these
boundaries and the previous repository rationale.

FreeBSD/OpenBSD base facilities and Go; API-first boundaries and approved PRD/EDD/Test Design admission. Preserve the narrow M2 single-account/writer, loopback TLS/PostgreSQL/local-key scope and custody/native gates. Broader M2 services are not admitted by this method adoption.

Keep current languages, tools, dependencies and support decisions at their
canonical local paths. Use the smallest implementation that meets current
acceptance, safety, recovery and accessibility requirements. A new language,
service, dependency or abstraction needs a present benefit and maintenance-cost
justification; significant direction changes need an owner decision. Preserve
existing immutable Suite/tool/source pins and approved exceptions. The consumer
source revision binds these local extensions; external sources retain their own
recorded revisions, hashes and content. Temper imposes no OS, toolchain or hosting.

### Verification and review

Read the canonical [policy section](docs/policy/verification.md#verification-and-review).

### Decisions and action authority

Read the canonical [policy section](docs/policy/integration.md#decisions-and-action-authority).

### Documentation for readers

Use the [documentation reference](.agent-temper/docs/reference/documentation.md)
for reader-oriented structure and original STE-informed plain-English procedures.
Do not claim formal ASD-STE100 compliance or reproduce its dictionary. Put the
result, prerequisites, working directory and meaningful recovery in task guides;
use consistent terms and synthetic examples. Separate reference from explanation
when readers benefit, without creating empty sections or duplicate documents.

README explains purpose, maturity and navigation; agent instructions provide entry
routes; contribution guidance explains delivery; this policy records decisions.
Product/user documentation owns supported behavior and setup/recovery. Decisions
explain tradeoffs; evidence retains actual source-bound observations. Keep live
work in its authority above. Preserve the existing installed/manual and browser
accessibility requirements, and distinguish proposed setup from executed support.

### Maintenance of the method

Use the existing work/review process for pin or extension updates, exceptions and
removal. Review semantic changes, compatibility, source retention, links/licenses
and a representative work item from pickup through completion. Owner decisions
are needed for authority or required-policy changes. Adoption findings belong in
[the owning item](https://github.com/gonz0w/aervium-core/issues/320); publish a sanitized upstream proposal only with
appropriate authority. A project-specific requirement is not a universal rule.

## Current execution boundary

Read the canonical [policy section](docs/policy/execution.md#current-execution-boundary).

## Codex routing selection

Read the canonical [policy section](docs/policy/model-routing.md#codex-routing-selection).

## One-time Temper adoption integration exception

Read the canonical [policy section](docs/policy/decision-history.md#one-time-temper-adoption-integration-exception). This decision is retained as expired history; it grants no current allowance.

## Terra product routing update — 2026-10-27

Read the canonical [policy section](docs/policy/model-routing.md#terra-product-routing-update--2026-10-27).

## One-time Terra routing integration decision

Read the canonical [policy section](docs/policy/decision-history.md#one-time-terra-routing-integration-decision). This decision is retained as expired history; it grants no current allowance.

## One-time Temper guidance integration — 2026-10-27

Read the canonical [policy section](docs/policy/decision-history.md#one-time-temper-guidance-integration--2026-10-27). This decision is retained as expired history; it grants no current allowance.

## One-time modular-policy integration — 2026-10-27

On 2026-10-27 the owner approved a one-time integration decision for this owning
modular-policy/checker adoption issue. For this exact separately reviewed patch,
the unchanged upstream checker, its inert synthetic contract cases, the upstream
read-only adoption auditor and trusted passive source/inventory/hash/link/role
checks may run on inert coordinator copies. No consumer module, existing validator,
hook, example command or product/native workload may execute there. No native
preimplementation red was run; exact reviewed upstream source plus meaningful
post-install positive/rejection evidence and separate source review substitute
for that missing adoption history. The checker behavior is not modified.

For this patch only, those source/configuration observations and separate review
replace unavailable mandatory BSD repository gates and commit hooks, which are
waived/not run, never passed. Existing SSH signatures, genuine author DCO, PRs,
separate review, manual title/DCO/signature checks and canonical verification remain.
Horvium's old pin-specific validator is not repaired or qualified by this decision.
Any base/head/source drift stops affected integration for renewed source review.
For this owning issue only, one temporary additional source-adoption WIP lane may
coexist with held/Review work; existing caps and native/product lanes otherwise
remain. This lane ends at this PR's merge or abandonment.
The decision ends at that same event; retain it as expired history thereafter. It is a finite integration allowance outside the standing selected
policy, and grants no future bypass, other WIP, retries, guest/runner startup,
tool installation, CI workflow/infrastructure change, model change, release,
deployment, key/trust change or control of unrelated work.

For this exact reviewed PR only, the three required contexts `repo-hygiene`,
`pr-title` and `dco` (integration_id 15368) may be removed temporarily one repo at a
time. Snapshot the complete current ruleset immediately before mutation, check
for drift and verify the exact temporary state. Merge only the separately
reviewed signed/DCO head with a SHA guard. Restore in a finally path on success
or failure: restore the complete original ruleset only if no concurrent drift
occurred; otherwise reconcile only the removed check rule while preserving all
unrelated edits. All other protections and Actions settings remain. Independently
read back and verify restoration; stop further integration until this is confirmed.
Never proceed to another repo or overwrite unrelated protection changes while
restoration is unresolved.
