# AGENTS.md

Instructions for coding agents and automated contributors.

1. Read `README.md`, `CONTRIBUTING.md`, and relevant `docs/` before editing.
2. Do not begin product implementation for a milestone without approved PRD/EDD/TDD documents.
3. Do not invent future APIs or dependencies not present in the active design.
4. Prefer FreeBSD/OpenBSD base facilities and Go standard library.
5. Do not introduce Linuxulator, Kubernetes, SPA frameworks, or large general-purpose frameworks without an accepted ADR.
6. Preserve API-first boundaries. The Console must not bypass public/Admin APIs.
7. Add tests with behavior changes; bug fixes require regression tests where possible.
8. Run repository checks before proposing completion.
9. Update documentation and compatibility matrices in the same change when behavior changes.
10. Keep changes small and coherent; do not perform unrelated cleanup.
11. Never commit secrets, credentials, private keys, generated cloud tokens, or captured customer data.
12. Treat research notes as evidence, not architecture, until adopted by an ADR/EDD.

## Solo-maintainer review gate

Leave pull requests open for @gonz0w to review and merge. Do not merge a PR unless
the user explicitly authorizes that PR's merge. The initial solo policy requires
PRs, signed history, required CI, and resolved conversations; independent
approving reviews become required when a distinct reviewer joins.
