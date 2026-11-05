# AWS Reference Account Safety

Reference testing is useful but dangerous if unconstrained.

**Current scheduling:** AWS comparison and its specific preparation are deferred
until the remaining local work is complete and @gonz0w has tested the project
personally, then decides whether to resume. Account setup is not requested.
This is a scheduling deferral; reference-dependent compatibility remains
unverified. Local completion does not authorize live AWS calls.

Requirements if the maintainer later resumes automation:

- dedicated disposable account/project;
- strict budgets/alerts;
- least-privilege test role;
- operation/resource allowlist;
- region allowlist;
- mandatory TTL/tagging;
- deterministic cleanup;
- concurrency and resource-count limits;
- no reference tests from untrusted fork PRs;
- manual approval for expensive/destructive suites.

The [M1 bounded comparison plan](testing/M1-aws-reference-plan-2026-10-08.md)
defines the first seven observations, proposed two-user/three-role fixtures,
normalization and cleanup acceptance. It implements no runner and authorizes no
live execution. The exact account/role policy and cleanup procedure require
review before the maintainer separately authorizes a bounded run.
