# Codex routing policy

This module owns role assignment, configured model/effort, fallback and resource limits. It applies to this repository under
[PROJECT.md](../../PROJECT.md). Owner and change authority: Cam (@gonz0w), through
the existing issue, policy-decision and review process. Its canonical path is
`docs/policy/model-routing.md`; local bytes are bound by the containing consumer
revision. The sole selection record, [policy.toml](../../policy.toml), records
prerequisites and declared conflicts. Compatible local obligations apply together.

Source: the former PROJECT.md sections retained below and the former AGENTS.md routing instructions; this extraction
changes their home, not their requirements. Commands and inline repository paths
remain relative to the repository root.

Verification: Review unchanged role configuration and source; observed runtime routing needs the fresh-client evidence below.

## Codex model routing

On 2026-10-24 the owner requested model-routed implementation subagents and then
explicitly directed all existing Temper adopters to install the reviewed profile.
This replaces the former no-optional-profile choice and read-only-only delegation
limit for bounded source work. The lead may assign accepted implementation with
explicit file ownership to a subagent; separate review remains required. No
native execution, operational control, access, release or merge authority expands.
Existing platform holds and per-PR maintainer approval remain in force.

| Role | Model | Effort | Assignment |
| --- | --- | --- | --- |
| `temper_workflow` | `gpt-6-luna` | `medium` | Routine read-only inspection and summaries. |
| `temper_product` | `gpt-6.1-terra` | `medium` | Bounded documentation, visual checks, authorized browser tasks and small specified UI fixes |
| `temper_implementer` | `gpt-6.1-sol` | `high` | Accepted source implementation and permitted checks. |
| `temper_analyst` | `gpt-6-astra` | `high` | Difficult analysis or separate consequential review. |
| `temper_reviewer` | `gpt-6.1-sol` | `high` | Separate ordinary review, never its own implementation. |

The local configuration is in `.codex/agents/`. Use at most three concurrent
subagents, within existing resource, retry and task limits; additional delegation
needs a lead assignment. Keep a small or tightly coupled task with the lead.
Provide the issue, relevant policy/source, acceptance, allowed edits and expected
evidence. Scope/authority/acceptance decisions and integration remain with the lead.

On ambiguity or repeated failure, preserve evidence and escalate to the lead;
use the analyst for a bounded hard question without inventing requirements.
If a selected model is unavailable, report that outcome. The lead may do the
work on its current model only when it satisfies existing capability, risk,
permission and resource requirements. Otherwise resolve the missing choice with
Cam. No silent substitution, changed ceilings or renewed retry allowance.
Cam owns changes to routing and fallback authority; ordinary task assignment
within this accepted map is delegated to the lead.

Role instructions do not create a separate sandbox. Never run a held check,
fixture or candidate merely because a role exists. Preserve all existing source,
BSD/native, review, signature/DCO and integration gates. Keep global defaults,
service tier, credentials, trust and permissions unchanged.

For this update, configuration is prepared; native project-role discovery and
observed runtime model/effort are **unverified**. In a fresh eligible Codex session,
exercise selected roles on bounded read-only policy tasks and inspect actual
client metadata. Requested settings or an agent's self-description are not proof.
Record observations and unavailable metadata in the owning issue. No measured
cost, quality or productivity benefit is claimed. Review future upstream/client
changes deliberately; imported template files do not update local roles silently.

## Terra product routing update — 2026-10-27

The owner authorized this workflow/model-routing update and integration after
review in [the owning issue](https://github.com/gonz0w/aervium-console/issues/45). Select `temper_product` with
`gpt-6.1-terra` / `medium` from the recorded upstream pin. This adds product-facing
work to the selected routes; the existing workflow, implementer, analyst and
reviewer settings remain unchanged. The local role is
[temper_product](../../.codex/agents/temper_product.toml).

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

## Agent assignment instructions

The entry-point instructions previously in AGENTS.md now have this canonical home.

### Model-routed delegation

Use the selected Codex profile and PROJECT.md routing policy. When useful, assign
routine inspection to `temper_workflow`, accepted implementation to
`temper_implementer`, hard analysis to `temper_analyst`, and ordinary separate
review to `temper_reviewer`. Supply the owning issue, applicable policy, relevant
source, acceptance and file ownership. Use a separate analyst for consequential
review where local policy requires it. The lead checks evidence and owns integration.
Existing execution holds and required owner decisions apply to every role.

### Terra product role

Under the routing policy in PROJECT.md, assign accepted bounded product
documentation, visual inspection, explicitly authorized browser tasks and small
specified UI fixes to `temper_product`. Keep existing role assignments and all
local execution/risk/review limits. The lead may select the recorded Sol
implementer fallback explicitly; missing tools or authority remain blockers.
