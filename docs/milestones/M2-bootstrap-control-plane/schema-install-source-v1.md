# Explicit schema installation source

The approved root installation design adds exactly
`aervium-ctl install --config <absolute canonical config path>`. Provision,
start and status never install, repair, revoke or create schema implicitly.
The selected PostgreSQL database, four application SQL roles, OS identities,
private directories, lock objects and authentication mapping must already exist.
Installation creates no role/database/account/key/credential/profile/listener.
Actual execution remains unavailable while compiled native acceptance is false
and the complete native catalog expectation is null.

## Check the installer offline

From the repository root with the prepared development tools, run
`make schema-check`. This read-only check needs no database or guest.
It should report five schemas, 22 declarations and 150 matching steps.

The [checker](../../../tools/check-schema-plan.py) verifies the pinned
[October fixture receipt](schema-native-fixture-receipt-2026-10-12.json)
and uses its digests for the [inventory](schema-source-inventory-v1.json)
and [fixture](schema-native-fixture-v1/install.psql). It checks each declaration
in its original design, including the full function bodies. It then compares
the shared fixture statements in order with the
[installer plan](../../../internal/statecontrol/schema_install.sql) and
checks each expected PostgreSQL command tag. This covers the role switches,
grants, revokes and installation record as well as object creation.

The fixture sets up a session, creates roles and wraps its work in a
transaction. The comparison starts at the first database revoke and stops
before the final commit. It maps the four fixture database references to
the installer's quoted database placeholder.

On failure, inspect the named source or the reported step and marker line.
For example, if a grant differs, compare its columns and recipient with the
fixture. Resolve unintended drift in the changed source. An intentional
contract change needs a new review. Preserve the historical receipt.

This comparison checks source bytes only. The [native test plan](schema-manifest-test-design-v1.md)
still requires installed catalog and effective privilege checks before use.

## Check what provision reads

The [query tests](../../../internal/statecontrol/installation_queries_test.go)
compare the empty-state query with the 17 application tables outside the
installation record. Reading one table twice would leave another unchecked
even if the result still contained 17 flags. The tests also check each version
column against its alias because every v1 version has the same value.

The same tests supply missing, duplicate, truncated, null, wrong-version and
wrong-digest records to five separate fake transactions. Inspection, key
registration, account setup, watermark advancement and attempt reservation
must each check the manifest and roll back before use. Account setup locks
the original anchor first. No watermark or attempt number may escape a
refusal. These checks use synthetic sessions and establish no native result.

The [operator tests](../../../internal/operatorprotocol/protocol_test.go)
start with a complete first-provision observation, including a delivered
profile. Missing or invalid installation, binding or catalog evidence must
yield `not-compatible`. Unknown evidence requires `recovery-required`.
These tests inspect SQL text and supplied observations without connecting to
PostgreSQL or authorizing startup.

## Installation sequence

The command uses the existing original-root config/target/environment-file-lock,
identity/native provenance and fixed root-to-existing-postgres worker route.
Protocol 8 selects a distinct root-only installation mode. Writer/service and
ordinary provision modes cannot enter it. Even the direct private child refuses
that mode before connection construction under the null gate. Once separately
qualified, it uses only the original advisory guard and one auxiliary installer
connection. Ordinary preexisting-table C13 admission cannot run against missing
schema; installation instead performs strict absence/role/creator/default
preflight and validates the complete resulting installation before COMMIT.

A fixed one-use `I` message carries only the original parent's captured absolute
attempt deadline. It has no SQL, role, DSN, credential, catalog, limit or success
field. Parent captures this wall before source/pipe guards; child clamps the SAME
wall under its original action. Guard checks, auxiliary opening, SQL preparation,
complete catalog observation, COMMIT, auxiliary close and acknowledgement all
stay within it. No failed or expired operation receives a renewed budget. Input
parsing and response pipes have bounded actual deadlines; positive completion
alone restores the original action ceiling for final ordered cleanup.

The concrete schema adapter performs one explicit read-write repeatable-read
transaction with fixed remaining-budget settings, creator/default preflight and
compiled statements derived from the adopted schema/creator/grants inventory.
It excludes the qualification fixture's role creation and all psql directives.
Temporary database CREATE for storage owner and bookkeeping-schema CREATE for
executor are revoked before final observation. Tables/schemas/indexes are
actually created under storage owner; the two functions under executor. No DROP,
overwrite, migration, repair, arbitrary statement or automatic retry exists.

Prepare leaves the original session in T after fixed DDL, immutable manifest and
seventeen empty application-relation checks. The worker then runs the actual
36-query full installed mapper on that SAME session and compares with separately
compiled native expectations. Detached metadata or a supplied boolean cannot
stand in for it. Only then does the concrete adapter perform exact COMMIT. A
failed final comparison takes the original rollback path; uncertainty is sticky.
The auxiliary connection must positively close before its result is sent. Root
retains advisory/file/source/native custody until the original worker and all
remaining cleanup have joined.

Success is one LF-terminated structured result:
`{"format":"aervium-operator-result","version":1,"action":"install","state":"installed"}`.
There is no profile path. Known failures after the installation attempt are fixed
structured operator errors with action `install`, state/commit respectively
`rejected`/`not_attempted` or `rolled_back`/`rolled_back`, with
`cleanup:"confirmed"` (exit 2). Unusable committed output or uncertain cleanup
reports state `recovery_required`, `cleanup:"unknown"` and preserves known
commit classification (`not_attempted`, `rolled_back`, `committed` or `unknown`)
(exit 3), never retry permission. An unconfirmed IPC/commit reports `unknown`. Ordinary pre-entry
shape/authority/busy/unavailable diagnostics keep the existing redacted grammar.
No SQL, path, raw server diagnostic or private linkage is printed.

Inspected pure tests exercise wire grammar, exact original-deadline refusal,
root-only mode, null gate before connection creation, fixed prepare→observe→commit
ordering, rollback on drift, unknown retention, replay refusal and CLI/error
mapping. The schema adapter has intercepted SQL/session fault tests. They supply
no native proof and execute no SQL/driver connection/worker/helper/private crypto.
Compile-only artifacts need fresh reproducible pins after the complete source
batch freezes. Native installation/catalog/permissions/cleanup qualification,
aggregate checks and publication remain held; source implementation is not
installation or release acceptance.
