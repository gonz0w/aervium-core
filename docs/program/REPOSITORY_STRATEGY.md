# Repository Strategy

## Decision

Start with three repositories:

1. `bsdcloud-core`
2. `bsdcloud-console`
3. `bsdcloud-conformance`

## Why not one repository for everything?

The Console must remain an ordinary API client and have an independent release cycle. The conformance suite must remain black-box and implementation-independent. Keeping those boundaries at repository level reinforces the architecture.

## Why keep core services in one monorepo initially?

The core services are highly interrelated and will share protocol/auth/resource/job libraries while the architecture is evolving. A monorepo provides atomic changes, unified test gates, and easier refactoring without forcing premature package publishing/version coordination.

Inside the core monorepo, preserve strict service boundaries. Separate repository does not equal good architecture, and same repository does not justify hidden coupling.

## Future split criteria

A core component earns its own repository when at least one is true:

- materially independent release cadence;
- distinct maintainer/ownership boundary;
- public reuse by unrelated projects;
- security isolation requires separate permissions;
- core monorepo build/test cost becomes meaningfully harmful.

Do not split simply because a folder becomes large.
