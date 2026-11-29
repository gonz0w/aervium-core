# Explicit installation source checks

Scope: approved explicit install command, fixed child IPC and schema transaction
source. See [source contract](../milestones/M2-bootstrap-control-plane/schema-install-source-v1.md).

Only inspected pure/intercepted selectors are permitted for this continuation:
`TestInstallPure`, `TestSchemaInstallPure` and the schema adapter's final documented
pure selectors. Fake session/owner boundaries validate actual fixed control flow;
no PostgreSQL, worker/root helper, credentials, keys or native fixture runs.

Required source verification includes host/FreeBSD vet/staticcheck/gosec,
vulnerability scans, repository foundation/lint/secrets and compile-only builds
with pinned Go 1.27.3. FreeBSD test executables and production worker binaries must
not execute. Broad aggregate/native checks and publication remain held. Preserve
initial failures rather than extending deadlines or suppressing scanners.

Independent focused race runs pass for the seven schema-adapter tests (2.900s),
four worker install tests (1.162s), and operator result test (1.156s). Parent
tests also cover preservation of a known COMMIT or ROLLBACK after a late source,
deadline or final pipe failure. The adapter injects failure at each of the 150
fixed steps, rejects contaminated role/default/object preflight, and retains
unconfirmed commit/cleanup ownership. These are intercepted source tests.

The [protocol 8 source-build receipt](M2-schema-install-worker-source-build-2026-10-23.json)
binds 132 inputs including embedded SQL to the worker artifact and parent-only
pin. The final signed candidate binds these inputs and independent reviews.
All historical artifacts
and receipts retain their prior exact source bindings. The native expectation
remains null and command activation false until separately qualified.
