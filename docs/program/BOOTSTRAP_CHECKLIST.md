# Bootstrap Checklist — Do This Before Product Code

## Organization

- [x] choose final project/org/repo names
- [x] choose license and add LICENSE
- [x] configure maintainer/security contacts

## Repositories

- [x] create core repo from `repos/bsdcloud-core`
- [x] create console repo from `repos/bsdcloud-console`
- [x] create conformance repo from `repos/bsdcloud-conformance`
- [x] replace `@PROJECT-MAINTAINERS` in CODEOWNERS
- [x] run `make hooks` in each clone
- [x] run `make check`

## Git host security

- [x] enable rulesets on `main`
- [x] require PR/status checks/conversation resolution; solo maintainer reviews and merges
- [x] require linear protected history / block force push and deletion
- [ ] enable dependency graph/review
- [ ] enable secret scanning + push protection where available
- [x] configure confidential email reporting (admin@fungalo.co)
- [x] configure Dependabot
- [x] set Actions default token permissions to read-only

## Documentation/process

- [x] approve project principles
- [x] approve milestone roadmap
- [x] approve PRD/EDD/TDD definitions/templates
- [x] approve compatibility levels/test environments
- [x] approve commit/branch/release policy
- [x] approve runtime dependency policy

## CI

- [x] pin all external actions by immutable SHA
- [x] enable repo hygiene workflow
- [x] enable PR-title convention check
- [ ] enable dependency review workflow when private-repo capability is available
- [x] plan FreeBSD/OpenBSD VM CI pins
- [x] document lab gate path

## M1 readiness

- [x] open M1 research issue
- [x] create M1 research folder/manifest
- [x] capture initial AWS model/tool source versions and BSD release references
- [ ] verify executable/module checksums, client behavior, OS patch levels and advisory applicability
- [ ] only then draft M1 PRD/EDD/TDD

See [observed bootstrap status](../engineering/bootstrap-status.md) for verified
controls, subscription-dependent limitations, and completed maintainer review.
