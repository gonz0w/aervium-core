# M2 fixed control transactions: source validation scope

The [implementation boundary](../milestones/M2-bootstrap-control-plane/durable-control-transactions-v1.md)
advances concrete PostgreSQL registration, time/counter transactions and locked
restart control loading. It does not implement complete durable state or service
activation.

Pure fixture tests must exercise the intended production executor's fixed SQL
and typed row handling, using an in-memory session at the private transport seam.
No test in this selection may connect to PostgreSQL, create a process, collect
native identity, generate/configure credentials or open a listener.

| Boundary | Required pure regression | Native/integration acceptance still required |
| --- | --- | --- |
| Registration | Exact manifest, all application relations empty, anchor before immediate-FK children, one transaction, no retry or upsert | Durable key-file-before-registration ordering, actual privileges/FKs/locks/flushes and partial-effect recovery |
| Independent bookkeeping | Exact bindings and one typed result; UTC pair equality/regression; reservation lower/upper bounds; sequential use | Actual function/catalog identity, distinct bounded connection and independence from outer rollback |
| Restart control | Account lock before authority reads; exact versions/digest/context/key/bootstrap lifetime/floor/time; refuse registration-only and missing state | Full bounded cross-row IAM/STS/audit/endpoint hydration, envelopes, time/certificates and public adapter behavior |
| Transaction result | Exact commit/rollback tags and transaction status, cancellation before/after commit, unknown acknowledgement is terminal, no query rescue | Real server/driver acknowledgement loss, pre-decode wire limits, connection/child/pipe cleanup and lock-last ownership |

Source compilation, vet/static analysis, vulnerability/security checks and
FreeBSD test cross-compilation may supplement these inspected pure tests.
Cross-built outputs are not executed. Exact commands/results and the signed
candidate/review binding are recorded in the local delivery record.

The current worker protocol still accepts guard operations only. This adapter
has no product invocation or credential/Seal/time authority. The native catalog
baseline remains null and activation refuses. Complete state/audit transactions,
restart hydration, key/clock/profile and steady service/command integration remain
open; pure results do not satisfy their real database or native acceptance.

Four historical Conformance fixture groups have unverified retirement and no
retained original identities. Aggregate fixtures, full `make test`/Go quality,
required CI and branch/PR publication remain held. No native, database or worker
child runs, C0 successor, credentials/security changes, reboot, unknown-process
cleanup or historical evidence reset are performed for this source batch.

The later [bounded restart source continuation](M2-durable-restart-composition.md) supersedes the guard-only IPC and incomplete-hydration source status above. This control checkpoint and its historical validation scope remain preserved; later source composition supplies no native acceptance.
