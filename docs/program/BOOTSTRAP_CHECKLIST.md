# Bootstrap Checklist — Do This Before Product Code

## Organization

- [ ] choose final project/org/repo names
- [ ] choose license and add LICENSE
- [ ] configure maintainer/security contacts

## Repositories

- [ ] create core repo from `repos/bsdcloud-core`
- [ ] create console repo from `repos/bsdcloud-console`
- [ ] create conformance repo from `repos/bsdcloud-conformance`
- [ ] replace `@PROJECT-MAINTAINERS` in CODEOWNERS
- [ ] run `make hooks` in each clone
- [ ] run `make check`

## Git host security

- [ ] enable rulesets on `main`
- [ ] require PR/review/status checks/conversation resolution
- [ ] require linear protected history / block force push and deletion
- [ ] enable dependency graph/review
- [ ] enable secret scanning + push protection where available
- [ ] configure private vulnerability reporting
- [ ] configure Dependabot
- [ ] set Actions default token permissions to read-only

## Documentation/process

- [ ] approve project principles
- [ ] approve milestone roadmap
- [ ] approve PRD/EDD/TDD definitions/templates
- [ ] approve compatibility levels/test environments
- [ ] approve commit/branch/release policy
- [ ] approve runtime dependency policy

## CI

- [ ] pin all external actions by immutable SHA
- [ ] enable repo hygiene workflow
- [ ] enable PR-title convention check
- [ ] enable dependency review workflow
- [ ] plan FreeBSD/OpenBSD VM CI pins
- [ ] document lab gate path

## M1 readiness

- [ ] open M1 research issue
- [ ] create M1 research folder/manifest
- [ ] pin current AWS models/tool versions and BSD releases
- [ ] only then draft M1 PRD/EDD/TDD
