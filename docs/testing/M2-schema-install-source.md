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

## Manifest and empty-state checks before commit

For [#110](https://github.com/gonz0w/aervium-core/issues/110) and
[#111](https://github.com/gonz0w/aervium-core/issues/111), the
[installer tests](../../internal/statecontrol/installation_commit_test.go)
compare the recorded installation statement with the
[writer projection](../../internal/statecontrol/sql.go) and the synthetic
v1 row. Require one insert before readback. The fake session supplies its
own readback, so it could otherwise hide a changed column order when all
contract versions equal one.

After a successful prepare, change one result in the held transaction.
The 37 cases cover each of 16 manifest fields, each of 17 application
table flags, and missing or duplicate results for each query. A bad
manifest must stop before the empty-state query. Each case requires
one confirmed rollback to idle, no commit and no further statement on
a repeated commit request.

Two temporary host test overlays independently exchanged certificate and
cursor columns in the recorded insert and omitted the final check before
commit. The corresponding tests failed. The unchanged installer passed
the state control race suite. This extends the
[writer compatibility checks](M2-operator-protocol.md#writer-compatibility-before-account-access)
using intercepted calls only. It leaves live PostgreSQL behavior, catalog
equivalence and installed operator acceptance open.
