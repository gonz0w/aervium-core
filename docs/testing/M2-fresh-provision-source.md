# Finite atomic provision source: validation scope

The [source composition](../milestones/M2-bootstrap-control-plane/fresh-provision-source-v1.md)
uses actual fixed SQL and retained staged control, not a simulator-only product
backend. Its inspected pure tests replace only the private session/child seam and
use supplied bytes. They do not run PostgreSQL, native observation, workers,
cryptography, key/certificate generation, listeners or account/security changes.

| Boundary | Pure checks | Still unrun |
| --- | --- | --- |
| Begin/phase ownership | Account lock first; exact empty/registered contexts, same attempt, no ordinary-operation escape, original dependency pause and terminal failure | Actual catalog/privileges/FKs/locks, native child/session behavior |
| Fixed creation | Immediate-FK SQL order/arguments/tags, immutable rows and complete readback bindings, exact successful provision audit pair | Full positive Prepare/Commit with an admitted literal CA/leaf fixture; no generation substituted |
| Commit/abort | Exact original acknowledgements, lost/late/error distinctions, definite rollback preserved and unknown retained | Real acknowledgement loss, flush/crash behavior and complete durable restart |
| Worker/parent | Canonical bounded packet/field envelope, stage versus commit codes, same-original registration, replay/order rejection, post-Prepare reservation refusal, final guard/uncertainty retention | Actual pipe/socket/driver joins, four real Seals and root key/profile publication |

Source compilation, vet/static/security/vulnerability checks and FreeBSD test
cross-compilation supplement these selections. Cross-built outputs are not run.
Final commands, hashes, review/signature/DCO and limitations are bound in the
local candidate record; previous reviewed checkpoints and failed evidence remain.

Native catalog acceptance remains null and activation refuses. Aggregate/full
test/CI and branch/PR publication remain held by four historical Conformance
groups without verified retirement/original identities. No C0 successor,
deployment, reboot, unknown-process cleanup or historical evidence reset occurs.
