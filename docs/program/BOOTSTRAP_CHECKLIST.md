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
- [ ] require PR/status checks/conversation resolution; solo maintainer reviews and merges
- [x] require linear protected history / block force push and deletion
- [ ] enable dependency graph/review
- [ ] enable secret scanning + push protection where available
- [ ] configure confidential email reporting (admin@fungalo.co)
- [x] configure Dependabot
- [x] set Actions default token permissions to read-only

## Documentation/process

- [ ] approve project principles
- [ ] approve milestone roadmap
- [ ] approve PRD/EDD/TDD definitions/templates
- [ ] approve compatibility levels/test environments
- [ ] approve commit/branch/release policy
- [ ] approve runtime dependency policy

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
- [ ] pin current AWS models/tool versions and BSD releases
- [ ] only then draft M1 PRD/EDD/TDD

See [observed bootstrap status](../engineering/bootstrap-status.md) for verified
controls, subscription-dependent limitations, and pending maintainer review.
