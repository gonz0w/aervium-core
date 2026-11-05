# Repository Strategy

## Selected source layout

Prepare Aervium in the existing Core repository with Core at root, Console in
`console/`, and Conformance in `conformance/`. This supersedes the initial
three-repository source layout below. It does not declare completed cutover,
archival, publication, native qualification or release acceptance. Originals,
issues, PR URLs, signed history and historical source-bound receipts remain.

Keep three Go modules and their existing paths. Console remains an ordinary
public/Admin API client; authorization and validation stay server/API-side.
Conformance keeps independent black-box assertions, without Core internal
imports or shared implementation-derived expected results. Repository proximity
does not relax those contracts or force common deployment/release qualification.

Root policy, hooks and explicit component aggregates govern combined checks.
Root Go `./...` excludes nested modules. See the
[combined contributor guide](../../CONTRIBUTING.md) and
[verification policy](../policy/verification.md). Before cutover, independently
qualify native repository commit, component prefix and tree identities and their
transfer/inventory overlap. Existing native manifest implementations and recipes
are unchanged and do not establish those new identities.

## Initial three-repository decision (historical)

The previous rationale is retained below for review and future split decisions.
It describes the original arrangement, not current combined check routing.

### Original decision

Start with three repositories:

1. `aervium-core`
2. `aervium-console`
3. `aervium-conformance`

### Why not one repository for everything?

The Console must remain an ordinary API client and have an independent release cycle. The conformance suite must remain black-box and implementation-independent. Keeping those boundaries at repository level reinforces the architecture.

### Why keep core services in one monorepo initially?

The core services are highly interrelated and will share protocol/auth/resource/job libraries while the architecture is evolving. A monorepo provides atomic changes, unified test gates, and easier refactoring without forcing premature package publishing/version coordination.

Inside the core monorepo, preserve strict service boundaries. Separate repository does not equal good architecture, and same repository does not justify hidden coupling.

### Future split criteria

A core component earns its own repository when at least one is true:

- materially independent release cadence;
- distinct maintainer/ownership boundary;
- public reuse by unrelated projects;
- security isolation requires separate permissions;
- core monorepo build/test cost becomes meaningfully harmful.

Do not split simply because a folder becomes large.
