# GitHub development workflow

The combined source repository keeps Core at root, Console in `console/` and
Conformance in `conformance/`. Their API-only and independent black-box boundaries
remain. Repository-wide delivery uses root policy, one root hook and the
[component aggregates](local-ci.md). A full change must pass all three module
gates; root Go `./...` is insufficient. Component-prefixed docs and imports do not
enter the closed root documentation exemption.

The shared Project remains live-work authority. Historical component issue/PR
URLs and milestone/native relationships remain valid in their original
repositories until an explicitly reviewed tracking cutover. Do not transfer,
close, duplicate or repin them merely because source was imported. The source
layout and local checkpoints do not constitute completed intake or cutover.
The repository-boundary wording below retains its original cross-repository
history; current source batches also identify every affected component.

The [shared private Project](https://github.com/users/gonz0w/projects/4) owns live
work across Core, Console and Conformance. The [roadmap index](../milestones/github-roadmap-index.md)
provides stable issue and milestone links. Git remains authoritative for approved
PRD/EDD/Test Designs, requirement IDs, contracts, ADRs, support matrices and exact
candidate evidence. Updating tracking does not approve a design or a release.

## Repository ownership and phase gates

Core owns AWS public contracts, signing/authorization, persistence, controllers,
BSD agents and native infrastructure. Console is an independent Go/server-rendered
HTML/HTMX API client: no direct database, bhyve, ZFS, PF or private audit access.
Conformance owns independent documented public API/client assertions and explicitly
categorized disposable operator/native fixtures; it must not import Core internals.

Repository milestones match the existing M0–M16 capability phases, with no delivery
dates. A Core acceptance gate coordinates cross-repository native sub-issues and
native blocked-by prerequisites. Percent complete is issue accounting, not release
qualification. The maintainer closes each phase and matching milestones only after
reviewing every applicable acceptance criterion and its evidence.

M0 foundation has historical closure evidence with subscription-dependent security
limitations. On December 15, 2026, Cam accepted the 23 scoped IAM/STS operations
for [M1 development](https://github.com/gonz0w/aervium-core/issues/1) and moved
extensive testing to beta. For M1, this decision replaces the requirement to
finish release qualification before closing the development milestone.
[Release review](https://github.com/gonz0w/aervium-core/issues/120) retains the
outstanding tests and compatibility decisions. No release or C1/C2 level was
approved. ADR-0002 still limits M2 to durable identity and bootstrap with
a single account and writer, loopback TLS, PostgreSQL and an
owner-restricted local key file for unattended restart. It does not admit broader
M2 NATS, OpenBao, jobs, agents, Admin HTTP, HA or production exposure.

AWS comparison remains fully deferred until local completion, personal testing and
an explicit maintainer decision to resume. Do not perform AWS calls or account,
credential, budget or provisioning setup while deferred. Dedicated native AMD64
measured performance is separately deferred; QEMU correctness/operability evidence
cannot satisfy that gate. Console C0–C3 planning tracks are distinct from platform
C0–C4 compatibility levels; the production Console proof remains program M8.

## Bounded issues

Reuse an existing tracker before creating another. One issue owns one observable
outcome in its implementing repository. Broad future capabilities are coordinating
gates plus research/design entry outcomes; decompose approved implementation slices
when picked up. Do not turn an unreviewed roadmap bullet into product authority.

Use these sections in order:

1. **Outcome:** concrete resulting behavior or bounded review decision.
2. **Acceptance:** observable checklist criteria and relevant evidence for closure.
3. **Design and requirements:** stable IDs and authoritative Git document links;
   say when IDs/design approval are still required instead of inventing them.
4. **Relationships:** parent acceptance gate and blockers, mirrored by native
   sub-issue/blocked-by relationships. Body links alone do not establish dependencies.
5. **Existing evidence:** merged PRs, exact candidates and receipts, retaining failed,
   skipped and historical limitations. Planned execution is not passing evidence.
6. **Tracking scope:** boundaries, exclusions and remaining acceptance.

Preserve useful area/kind/security/test labels. Use one workflow status label and
one canonical priority label; triage changes work-form defaults to the actual kind.
Types: `type:feature`, `type:research`, `type:acceptance`, `type:tracking`,
`type:documentation`. Bugs retain the useful bug/kind label plus an applicable type.
Priorities: `priority:P0` urgent security/release blocker, `priority:P1` current
phase work, `priority:P2` future work. Deferred work remains open, with the reason
in its scope and real prerequisites represented natively; blocked is not a second
workflow status.

| Project Status | Sole workflow label | Meaning |
| --- | --- | --- |
| Backlog | status:backlog | Planned, awaiting design, decomposition or prerequisites |
| Ready | status:ready | Bounded next action with no open prerequisite blocker |
| In progress | status:in-progress | Active implementation, research or qualification |
| Review | status:review | Concrete PR or decision awaiting maintainer review |
| Validation | status:validation | Relevant acceptance evidence or manual result remains |
| Done | status:done | This issue's criteria/evidence are met and the issue is closed |

Project Phase is M0–M16 and matches the repository milestone; option descriptions
name the actual capability. Priority is P0/P1/P2 and matches its canonical label.
An open PR puts its scoped delivery issue in Review; merged code with remaining
acceptance puts its gate in Validation. Never auto-close an acceptance gate from
an implementation merge. A closed component qualifies only its stated outcome,
not broader native, integration, browser, performance, reference or release gates.

## Project views and manual synchronization

| Saved view | Filter | Layout/grouping |
| --- | --- | --- |
| All work | `is:issue` | Table grouped by Phase |
| Current phase | `is:issue phase:M2 is:open` | Status board, repository rows |
| Ready next | `is:issue status:Ready is:open` | Table grouped by Repository |
| Acceptance gates | `is:issue label:"type:tracking","type:acceptance"` | Table grouped by Phase |
| Completed evidence | `is:issue is:closed status:Done` | Table grouped by Phase |

Current phase follows admitted M2 delivery; open M1 gates remain visible in All
work and Acceptance gates. Change the current-phase filter explicitly at admission.
GitHub may add native sub-issues to the Project with its built-in setting; do not
assume it sets Status, Phase or Priority. Merge/close/status automation is disabled.
There are no new Actions workflows, paid runners, external synchronization services
or tracking runtime dependencies.

On creation, pickup, PR opening, merge, validation and closure, manually synchronize
issue state, exactly one status label, priority label, repository milestone and
Project Status/Phase/Priority. Add any missing Project item explicitly. Check native
parent/blocker edges, links and readiness after changing dependencies. Form text
does not apply labels or fields automatically. Do not close/reopen a parent
solely from sub-issue percentages. Preserve skipped/unavailable controls as limits.

## Issue-driven pickup and review

For `continue`, inspect current PRs and the highest-priority unblocked Ready issue.
Read repository AGENTS/CONTRIBUTING, approved PRD/EDD/Test Design and contracts/ADRs
before editing. Verify blockers are actually complete; update In progress when
work starts. If delivery is blocked, independent bounded research may proceed.
Do not begin product implementation merely because a milestone/issue exists.

### Coherent delivery batches

Choose a complete capability or integration outcome as the PR boundary. Keep
related approved components, normal/fault integration coverage, documentation and
candidate evidence in one review batch. Several bounded issues may share a PR;
one issue per outcome does not require one PR per issue. Preserve each issue's
acceptance, dependencies and evidence, and synchronize every linked issue.

At pickup, inspect the remaining approved work under the coordinating gate and
state the combined deliverable before editing. Continue through related work
within that scope instead of stopping at each component. Split when repositories
differ, required design admission must precede implementation, an independently
risky migration/security boundary warrants separate review, or a real blocker
prevents the remaining outcome. Document the reason for any smaller delivery.
Native/integration/performance/release gates retain their full criteria even when
several components merge together. Routine process/status documentation travels
with the relevant delivery PR.

Use focused verification while iterating and run required checks against the
final review candidate. Batch full qualification at meaningful integration or
milestone checkpoints where the existing selector permits; preserve conservative
selection and rerun when changed sources, failures or new risk require it.

Use short-lived branches, Conventional Commit summaries and `git commit -S -s`.
All contributor commits and canonical squash history retain verified signatures
and DCO trailers; the final maintainer author's sign-off also belongs in the
squash message. Release tags remain signed under the existing release policy.

PRs use fully qualified `Refs gonz0w/aervium-repo#number` for broader gates and
cross-repository coordination. Use `Closes` only when that specific issue's every
criterion is satisfied by the PR and evidence. Link IDs, approved design, candidate
revisions, actual checks and limitations. Checklists/CI do not substitute for
maintainer design/evidence approval. Leave PRs open for @gonz0w; no automatic merge.
The existing solo policy and protected history/checks/conversation requirements
remain; independent approving review begins when a distinct reviewer joins.

## Evidence and focused verification

Run repository foundation/lint/tests/secret checks for documentation/templates.
Existing selectors conservatively use full CI for unknown configuration changes,
including issue forms; do not weaken selection to save tracking time. For product
work use relevant component/fault and public/operator integration checks, preserving
risk-sensitive signing/identity/persistence/crypto/shared transport gates. Batch
full native/client/extended-fuzz checkpoints at meaningful candidate milestones;
do not repeat a successful full run on an unchanged head without new risk/failure.

Candidate receipts name exact sources, tools/modules/packages, OS/patch levels,
compiled/named inventories and cleanup. Cross-builds are not native execution;
portable fixtures are not installed libc/source custody; source review alone is
not source-to-binary reproducibility. Historical failures and platform skips remain
recorded. New M2 parsers do not retroactively enlarge an eleven-target M1 receipt.
Browser/resource/self-hosting and release support require their own relevant gates.

Do not include secrets, private keys, customer payloads, raw credential-bearing
captures or private inventories. Follow SECURITY.md and report confidential issues
to admin@fungalo.co; tracking migration does not alter disclosure policy.

## Recoverable migration and future maintenance

The migration uses deterministic `aervium-roadmap:<key>` HTML markers, retains
existing issue/milestone IDs, snapshots before state and records resolved IDs plus
an operation journal. A retry first searches markers/IDs and reads remote state;
never blindly repeat creation after an unknown outcome. Preserve useful labels
and previous bodies as explicitly historical issue evidence, then reconcile only
planned fields/edges. Do not delete/recreate trackers to repair status.

The local migration audit under the ignored workspace `.tools/` contains the plan,
before snapshots, resolved ID map, journal and read-back verification. It is an
operator recovery record, not a runtime dependency or second status database.
The committed stable index/verification receipt links the migrated outcomes and
records the migration checks; all subsequent live state belongs to GitHub.

## Portable method and local mapping

[PROJECT.md](../../PROJECT.md) composes the pinned
[Agent Temper core](../../.agent-temper/METHOD.md) with this local workflow.
PROJECT selects Codex routing; the GitHub profile remains inactive. Keep the
existing status/priority/phase mapping,
manual Project synchronization and native parent/blocker relationships. Imported
example labels never rename local states or create a second queue. Record missing
policy questions in the owning issue and persist the owner's answer in project
policy or its canonical decision record before dependent work.
