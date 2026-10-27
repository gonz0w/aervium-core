# Aervium Core project policy

Adopt the pinned [Agent Temper method](.agent-temper/METHOD.md) as the portable development
method. The [source record](.agent-temper/SOURCE.md) identifies the immutable revision and retained
bytes. The [Codex routing profile](.agent-temper/profiles/codex.md) is selected. Existing local verification and
GitHub practices remain local extensions; the GitHub and strict-test-first profiles remain inactive.
[README](README.md) and the linked approved milestone specifications own product scope. This policy owns development decisions and
authority; it does not replace those product contracts.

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

On an admitted appropriate BSD executor, foundation checks remain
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
scope only. The later Codex routing selection extends this allowance only to bounded
implementation delegation; candidate/native execution, other-resource control
and merging retain their existing gates. Self-review remains self-review;
an agent review is not an independent human approval or a GitHub approving review.

### Decisions and action authority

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

The owner's current [BSD-only LAB direction](https://github.com/gonz0w/suite-standards/issues/33)
controls this project. All repository checks, commit hooks, tests, builds,
scanners, formatters and content/document validators must run on an admitted
appropriate BSD executor. Mac/Linux may perform trusted source coordination and
read-only source review; they must not execute these repository checks or
candidate workloads. A tool command listed below is a required gate, not host
execution permission. No new executor or runner startup is authorized here.
The owning [Aervium Core hold](https://github.com/gonz0w/aervium-core/issues/319)
also remains controlling.

Prior adoption-only host/runner/fixture exceptions are exhausted and do not
cover this routing update or another candidate. Preserve their results as
historical observations. Missing BSD validation remains blocked/not run; do not
reuse an expired exception, bypass a hook, weaken a selector or relabel host
observations as accepted BSD evidence. This boundary applies to the lead and
every configured role. New execution admission needs the owner's explicit scope.

## Codex routing selection

On 2026-10-24 the owner explicitly requested the existing Temper adoption update
and Codex routing selection. This replaces the previous no-optional-profile
decision for Codex only. The selected profile supplements the method; local
contracts and execution, access, native, release, deployment and merge gates
continue to apply. Cam owns changes to this routing selection and its authority.
The primary chat keeps its current configured model.

| Role | Model / effort | Local applicability |
| --- | --- | --- |
| `temper_workflow` | `gpt-6-luna` / `medium` | Bounded routine read-only inspection, summaries and evidence collection. |
| `temper_product` | `gpt-6.1-terra` / `medium` | Bounded documentation, visual checks, authorized browser tasks and small specified UI fixes |
| `temper_implementer` | `gpt-6.1-sol` / `high` | Owner-accepted bounded implementation with explicit nonoverlapping file ownership and authorized checks only. |
| `temper_analyst` | `gpt-6-astra` / `high` | Difficult bounded read-only analysis or separate complex review. |
| `temper_reviewer` | `gpt-6.1-sol` / `high` | Separate bounded read-only final source/policy/evidence review. |

Role files live in `.codex/agents/`, outside the immutable bundle. The owner
explicitly selected model-routed implementation subagents and authorized this
fleet update on 2026-10-24 so existing adopters are ready. This replaces the earlier
read-only-only delegation allowance with bounded implementation delegation within
owner-accepted work and explicit nonoverlapping file ownership. The reason is to
apply the accepted role routing while the lead retains integration and authority
decisions. Existing read-only inspection and separate review remain permitted.
No generalized operational, native, execution or merge authority follows. No role may execute a held candidate, native workload or check.
A reviewer must not author the change it supplies required separate review for;
agent review does not supply independent human or GitHub approving review.

The lead owns work selection, tracker writes, integration and returned-evidence
validation. Supply the issue with discussion, applicable policy, relevant source,
acceptance, inputs, edit boundaries, checks and stop conditions in each assignment.
Use at most three concurrent spawned agents, excluding the primary, and honor
stricter existing resource, WIP and ownership limits. Recursive delegation needs
a lead assignment; role configuration grants no additional spending or access.

If a selected role/model is unavailable, record the failure and observed settings
without silent substitution. The lead may perform the bounded work on its current
model only when existing permission, resource and quality requirements permit;
otherwise obtain the missing owner decision. Preserve failed evidence and return
ambiguous scope or repeated failures to the lead.

TOML/source validation establishes configuration only. Actual discovery and
model/effort routing remain **unverified** until a fresh supporting Codex client
exercises each applicable role and exposes observed runtime metadata. Record
client/version, source, requested and observed settings, results and limits in
the owning update item. Existing chats and agents do not switch models when these
files change. Do not change project trust, permissions or integrations to make
a routing check pass; unavailable metadata stays an explicit limitation.


## One-time Temper adoption integration exception

On 2026-10-27 (UTC), Cam approved a one-time exception for the Temper
workflow and model-routing-only update in https://github.com/gonz0w/aervium-core/issues/323.
Completed separate source/policy review supplies this adoption-only acceptance;
unavailable native commit hooks are waived for this change. The three unavailable
required Actions checks (`repo-hygiene`, `pr-title`, `dco`) may be temporarily
removed one repository at a time to merge the exact reviewed PR head, then
restored immediately after merge or on failure.

Existing SSH-signed contributor commits, actual-author DCO, PRs, separate review
and all other protections remain required. This approval ends with that merge.
It grants no CI infrastructure, product, release, deployment or future bypass
authority. Native checks and actual runtime model routing remain unverified.

## Terra product routing update — 2026-10-27

The owner authorized this workflow/model-routing update and integration after
review in [the owning issue](https://github.com/gonz0w/aervium-core/issues/325). Select `temper_product` with
`gpt-6.1-terra` / `medium` from the recorded upstream pin. This adds product-facing
work to the selected routes; the existing workflow, implementer, analyst and
reviewer settings remain unchanged. The local role is
[temper_product](.codex/agents/temper_product.toml).

Use the product role only for accepted documentation, visual inspection, explicitly
authorized bounded browser tasks and small UI fixes with specified behavior and
observable acceptance. Substantial implementation stays with the implementer;
ambiguous design goes to the analyst. Existing risk, platform, execution and
separate-review requirements override a routine product assignment. The author
cannot supply its own required separate review.

For this role only, the lead may explicitly select `temper_implementer` with
`gpt-6.1-sol` / `high` as the one approved fallback when Terra is unavailable or
cannot perform the task with available tools. Record that selection and confirm
capability, tool availability, existing permissions and task/resource limits
before dispatch. Missing tools are not installed by choosing another model.
Retain stricter dispatch/risk rules and stop if the fallback is unsuitable. Other
routes keep their existing fallback policy; no automatic substitution, recursive
delegation, extra retry or higher limit follows.

Terra requires a supporting client/account; Codex CLI requires 0.159.0 or newer.
Start a fresh consumer session and inspect actual role/model/effort metadata
before claiming observed routing. Configuration and source review do not prove
runtime discovery, model execution or measured quality/cost benefit. These remain
unverified until observed. This selection changes no primary-chat model, CI,
hooks, trust, permissions, product/platform or consequential-action authority.

## One-time Terra routing integration decision

On 2026-10-27, Cam approved the reviewed one-time Terra routing integration
proposal for [this owning issue](https://github.com/gonz0w/aervium-core/issues/325). Separate exact-source review supplies
acceptance for the declarative workflow/model/provenance patch. Required native
BSD checks and commit hooks are waived/not run for this patch only; SSH signatures,
genuine author DCO, PRs and separate review remain. One additional bounded routing
batch is permitted for this repository, ending at merge or abandonment. This
decision expires at that PR's merge or abandonment and authorizes no CI
infrastructure, product, release, deployment, other permission/protection change,
future bypass or runtime-routing claim.

For this exact reviewed PR, only the three required Actions contexts
`repo-hygiene`, `pr-title` and `dco` (each integration_id 15368) may be temporarily
removed one repository at a time. All other rules remain. Take a fresh complete
original ruleset snapshot before mutation and verify the intended temporary
state. Compare current state before restoration to detect concurrent changes.
Restore the complete original immediately on merge or failure; if unrelated
protection edits occurred, preserve those edits and reconcile restoration of only
the removed original check rule. Verify restoration readback before any further
integration; normal unchanged state must exactly match the full original snapshot.
Do not overwrite unrelated protection edits or continue if restoration is
unverified. No unavailable check is reported as passed.

No VM, runner, publisher, tool installation, extra retry or infrastructure startup
is included. Existing failed evidence remains failed; earlier exceptions stay
expired outside this exact Terra patch and policy recording.

## One-time Temper guidance integration — 2026-10-27

On 2026-10-27 the owner approved a one-time integration decision for this owning
Temper guidance-refresh issue. For this exact reviewed pin/provenance patch only,
the upstream read-only auditor and trusted passive source/inventory/hash/link/
role-preservation checks may run on inert coordinator copies. Separate source
review and those checks replace unavailable required BSD gates and commit hooks,
which are waived/not run, never passed. Existing SSH signatures, actual-author
DCO, PRs, separate review and canonical verification remain. No consumer check,
module, hook or product/native workload may execute on that host. The decision
ends at this PR's merge or abandonment and grants no future bypass, CI workflow/
infrastructure change, executor startup, model change, release or deployment.

Owning work: [issue #327](https://github.com/gonz0w/aervium-core/issues/327).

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
