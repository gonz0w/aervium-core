# Execution boundary

This module owns executor admission, host restrictions and source/native execution. It applies to this repository under
[PROJECT.md](../../PROJECT.md). Owner and change authority: Cam (@gonz0w), through
the existing issue, policy-decision and review process. Its canonical path is
`docs/policy/execution.md`; local bytes are bound by the containing consumer
revision. The sole selection record, [policy.toml](../../policy.toml), records
prerequisites and declared conflicts. Compatible local obligations apply together.

Source: the former PROJECT.md sections retained below; this extraction
changes their home, not their requirements. Commands and inline repository paths
remain relative to the repository root.

Verification: Establish executor availability and explicit authority before a check; preserve unavailable evidence.

## Current execution boundary

The owner's current [BSD-only LAB direction](https://github.com/gonz0w/suite-standards/issues/33)
controls this project. All repository checks, commit hooks, tests, builds,
scanners, formatters and content/document validators must run on an admitted
appropriate BSD executor. Mac/Linux may perform trusted source coordination and
read-only source review; they must not execute these repository checks or
candidate workloads. A tool command listed below is a required gate, not host
execution permission. No new executor or runner startup is authorized here.
The owning [Aervium Core hold](https://github.com/gonz0w/aervium-core/issues/319)
also remains controlling.

Prior adoption-only host/runner/fixture exceptions are exhausted and do not
cover this routing update or another candidate. Preserve their results as
historical observations. Missing BSD validation remains blocked/not run; do not
reuse an expired exception, bypass a hook, weaken a selector or relabel host
observations as accepted BSD evidence. This boundary applies to the lead and
every configured role. New execution admission needs the owner's explicit scope.
