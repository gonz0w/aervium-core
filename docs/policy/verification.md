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

Source/host checks and BSD cross-builds cannot close native acceptance. A local
signed checkpoint is not an admitted delivery or passing provider CI. Existing
intake, execution, publication and exact-PR merge requirements remain.

Required combined checks run from the repository root. `make monorepo-source`
sequentially runs Core, Console and Conformance `check lint secrets`.
`make monorepo-precommit` runs all three `check secrets` through the one root
hook. Existing component-local targets retain their meanings.

`make monorepo-full` is the full integration route: Core `check lint test secrets
go-quality`, Console `check lint test secrets`, then Conformance `check lint test
secrets go-quality`. Console `test` includes Go format/vet/tests. Foundation
fixtures and Go quality execute code and subprocesses; inspect/admit their effects
under the execution policy. Missing tools or a component failure stops success;
no automatic installation occurs inside these aggregates. Root Go `./...` omits
nested modules. Local focused helpers do not narrow this required full route.

Only the closed root allowlist or the [explicitly bound pair](#bounded-architecture-and-roadmap-review)
can select the docs route. Prefixed component docs, imports, mixed/unknown paths, removals and mode
changes select full or fail closed. Required `repo-hygiene`, `pr-title`, `dco`,
signatures, DCO, resolved conversations and separate review remain binding.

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

## Main integration

Under the owner-approved [#319](https://github.com/gonz0w/aervium-core/issues/319)
change, verify the applicable scope on the current PR before merge. Replace the
automatic full rebuild on every main push with the hosted, read-only
`Canonical source audit`. It runs independently of the PR routing switch.
It checks the signed squash and sole parent against the push, one matching
merged PR to main, identical reviewed and integrated trees, and successful
GitHub Actions results for all three required checks on that head.

Record the audit result for the exact integrated SHA. Missing, skipped or
failed evidence blocks integration sign-off after merge. Investigate and
resolve the discrepancy before accepting the revision. For a full checkpoint,
obtain executor approval, dispatch Repository foundation and verify the run
SHA against the intended commit. A dispatch cannot replace missing PR or
signature evidence. The audit preserves the PR's actual scope. A docs or
bootstrap result supplies no full, native or release qualification.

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

## Prepared documentation CI route

The required hygiene job has a closed docs/full decision before composite effects.
Only the exact regular-file add/modify paths in `tools/ci-docs-scope.py` are eligible;
unknown, mixed, removed, renamed or mode-changed inputs retain full selection.
The clean executed checkout remains GitHub's event commit. PR docs scope needs
its exact two parents to be the event base and PR head, with the base matching
fetched main. Classify the complete base-to-executed-merge diff, including modes
and statuses. Unknown topology or stale/missing inputs retain full work or fail
closed. Push and manual events do not use the new docs exemption.
The full branch always runs all three components; local focused helpers cannot
narrow combined acceptance. Nested component workflows remain inert source.

The docs branch uses admitted component-specific cached tools for root
`make monorepo-source` and
checks exact repository source, bundle structure and manifest consistency before
and after those commands. Inspect the root and two component policy manifests
with three explicit roots; component paths are relative to their own directories.
It performs no bootstrap, installation, product tests or Go work; missing tools
fail. This consistency check supplies neither source authentication nor policy
admission. Before every pin update merges, compare all ten payload files against
a trusted immutable upstream export and independently confirm the declared
revision and tree. Source/license/provenance, semantic compatibility and separate
final review remain mandatory; CI consistency does not replace or waive them.
Roles, selection, workflows, checkers, selectors, tests, dependencies and other
executable changes cannot claim this docs scope. Separate policy review remains
required, including for allowlisted policy prose.

This CI implementation itself selects full. Source preparation and local checks
do not lift executor, publication or native holds. Publication needs an available
admitted executor and exact effects authority, or a separately reviewed explicit
bootstrap-gate disposition. Required provider checks, signatures, actual-author
DCO, separate review and per-PR maintainer merge authority remain binding.

## Bounded architecture and roadmap review

The separate source route is inactive by default. It requires an externally
reviewed PR number, exact base and head, a trusted owner-authored same-repository
PR to main, attempt one and no hosted bootstrap. On that route the complete
merge diff must contain exactly two regular 100644 file modifications,
`docs/architecture/baseline.md` and `docs/milestones/ROADMAP.md`. No additions,
other paths or mode changes qualify. A scope other than docs fails hygiene
before cache attachment. The normal allowlist is unchanged.

All three required jobs retain their existing names and checks. The dedicated
runner must have no general execution label such as `aervium-local`. Require
[explicit admission and teardown](../engineering/local-ci.md#isolated-documentation-run)
before any use. This workflow change itself requires full verification or a
separately approved bootstrap transition under [#319](https://github.com/gonz0w/aervium-core/issues/319).
It cannot qualify itself. No native, registration or publication authority follows.

## Inactive finite bootstrap proposal

This proposal needs a distinct exact owner activation decision. With repository
Actions variable `TEMPER_CI_BOOTSTRAP` absent, the original self-hosted labels,
timeouts, docs/full selection, cache and full CI-change gate remain unchanged.
Candidate files, labels and PR text cannot activate it. The proposed exception
uses isolated GitHub-hosted `ubuntu-24.04` jobs only for a same-repository,
owner-authored PR to main on attempt one while that nonsecret variable is present.
All Mac listeners stay off. Other events retain their offline self-hosted route;
a present malformed binding on the hosted route fails before checkout/download,
never falls back to product work and never supplies skipped-success contexts.
This is a finite hosted-usage/tool-download proposal, not standing runner admission.

The strict external binding names repository, exact head/base/expected merge tree,
genuine review reference, nonce, public owner-control `activation_reference` and a UTC
issued/expiry window of at most one hour. Before checkout, each job reads only
the fixed public Temper issue 41 comment endpoint, verifies owner `gonz0w` and
issue identity, and requires one matching actual run ID, attempt one and the three
fixed job IDs. Before publication, approve the head tree as expected only when
frozen base is its ancestor; no provider preview exists yet. Before issuing a run
permit, the controller must GET the actual PR preview commit and Git commit API,
requiring ordered parents [base, head] and the approved expected tree. Hygiene
independently proves its executed merge before Python/tool downloads.
Pending/missing permits may wait at most forty seconds; wrong IDs,
revocation, malformed data, expired or mismatched inputs fail closed. Each source
phase and final metadata success rechecks the permit/deadline. URL shape and
self-consistent hashes do not authenticate a review or confer setter authority.

Hygiene verifies the actual synthetic merge parents, fetched main, approved tree
and clean source before preparation. It uses immutable pinned setup-python for
Python 3.14.7 and the unchanged direct `tools/bootstrap-tools.py` development-tool
bootstrap, never `make tools` or Go bootstrap. It skips the Mac cache, then runs
real source/lint/secret checks and focused CI regressions with source checks before
and after. Hosted hygiene is capped at ten minutes, metadata jobs at five minutes,
and each preparation/check phase at five minutes. First entry needs at least
eleven minutes remaining for hygiene and six for metadata (job cap plus one
minute); later phases still reject expiry. Full product/native checks are
explicitly NOT RUN. Trusted comparison of all ten upstream files, revision/tree
confirmation, semantic and separate final review remain mandatory before merge.
Required provider contexts, signatures, actual-author DCO, protections and per-PR
maintainer merge authority remain binding. Old operational holds are not renewed.

Activation requires an external one-use ledger/controller: one permitted actual
run per repository, no reopen/rerun or automatic retry, and no later reassignment
of a consumed grant. Eighteen jobs and 120 job-minutes are the authorized expected
budget, not a hard provider allocation cap; refused duplicate VMs can still incur
usage before the first guard. The operator must enforce an absolute deadline,
cancel only owned run IDs (including queued post-merge pushes), collect completion
or cancellation and provider teardown evidence, and stop all owned activity before
revoking the ledger/clearing variables. No startup of a Mac listener is included.
Preparing or merging this inactive proposal grants no hosted execution, download,
variable/comment write, publication, merge or other operational permission.
