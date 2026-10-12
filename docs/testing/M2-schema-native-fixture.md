# M2 initial schema native fixture — bounded evidence

Tracked by [Core #215](https://github.com/gonz0w/aervium-core/issues/215) under
[schema gate #110](https://github.com/gonz0w/aervium-core/issues/110).
Authority: [admitted manifest](../milestones/M2-bootstrap-control-plane/schema-manifest-v1.md),
[source inventory](../milestones/M2-bootstrap-control-plane/schema-source-inventory-v1.json)
and [fixture](../milestones/M2-bootstrap-control-plane/schema-native-fixture-v1/README.md).

Status: PASS for the bounded native fixture at signed/DCO source
`b51f501fc3d658cea43eb706ac0bdad1fd8ea600`, 2026-10-12. The
[structured receipt](../milestones/M2-bootstrap-control-plane/schema-native-fixture-receipt-2026-10-12.json)
records all 172 named passing observations and retained failed attempts.
The evidence commit adds documentation only; fixture bytes remain identical.
The fixture materializes eighteen tables, two functions and two explicit indexes
inside one explicit transaction, with exact creators/default/role/DML grants.
No product database, signing secret, listener or deployment is created.

The disposable guest uses FreeBSD 15.1-RELEASE-p4 kernel/running kernel/userland
and PostgreSQL 18.6 with the exact client/server archives admitted by Core PR #77.
QEMU TCG native correctness does not qualify measured AMD64 performance.

## Historical pilot limitations

The first wrong-peer probe expected psql's startup error to expose SQLSTATE 28000.
It did not. The final controller records the actual explicit peer-authentication
client error category; ordinary permission errors still require SQLSTATE 42501.
The earlier failed controller expectation remains in the private audit.

The second pilot detected remaining PUBLIC type rights on automatically created
table row types despite global creator type-default revocation. A rolled-back
explicit row-type REVOKE succeeded. The final SQL explicitly revokes each row
type before COMMIT, and verifies effective rights on its generated array type.
The pinned PostgreSQL source resolves array privileges through their element type;
array null ACLs are not independent grants. The failed pilot is preserved and is
not a passing complete-manifest receipt. The admitted manifest clarification
changes no table/column/function or public API contract.

## Remaining acceptance

All 172 named observations pass; the fixture database/process/socket and guest
are stopped, rotated SSH keys are removed and the baseline image checksum is
unchanged before/after. Only one fixture SQL connection is used at a time. Zero-row DML proves permission enforcement, not valid durable
state/authorization/crypto/quota/audit/restore transitions. Symbolic column/constraint
observations are not the full runtime catalog baseline. Complete M01–M16 and
B/I/A/E/R/T, private ownership/startup/public/operator/crash/resource/release gates
remain open; AWS and measured AMD64 performance remain deferred.

## Exact source, observations and provenance

The admitted source inventory digest remains unchanged. All 22 CREATE declaration
hashes and exact login grant lists independently match the concrete SQL. The
installed guest SQL byte digest matches the signed candidate; both exact function
bodies are compared against admitted source, alongside native attributes and ACLs.
The receipt hashes the controller, SQL, complete private native result and symbolic
column/constraint observation. That limited projection remains **not a runtime
baseline**, and no gate accepts a null baseline as startup permission.

Passing observations cover exact table/schema names and ownership; native
constraint enforcement/validity/NO ACTION flags; backing/explicit index validity;
stock RI trigger linkage; effective grants and grant options on every table and
column for both actual peer logins; real permitted zero-row DML and denied
TRUNCATE/DDL/TEMP/SET ROLE; executor scope, creation-right removal, function flags/
bodies/execution and PUBLIC row/array-type rights. Synthetic bookkeeping checks
cover locking, positive reservation/time results, missing/null binding and
regressing/invalid time, direct-write/history/manifest rejection and attempt cap.
They do not test complete valid identity/audit/secret/certificate state transitions.

Exact PostgreSQL client/server, ICU and libedit archive hashes come from retained
reviewed dependency-admission inputs and match the staged guest archives. Installed
runtime-file integrity passes. The native host is an authenticated pkgbase-updated,
rebooted FreeBSD 15.1-RELEASE-p4 guest. SQL uses only the private Unix socket with
exact peer mappings; the inherited builder is not a proposed distribution.

Two additional failed controller candidates are retained: one excluded the
admitted boolean type; the next excluded digits in existing SHA-256 column names.
The final signed controller accepts exactly the admitted six builtin types and
bounded identifier form. Neither earlier failed candidate is a passing receipt.
No unchanged full native/client suite was repeated; these retries corrected
specific failed fixture expectations. Existing conservative CI still selects the
full Go verification lane for new .py/.psql fixture sources; selection is unchanged.

## Current advisory observation and limits

The 2026-10-12 native `pkg audit -F` reports inherited builder Python 3.12.14
([POP3 advisory](https://vuxml.freebsd.org/freebsd/6d3488ae-2e0f-11f1-88c7-00a098b42aeb.html),
[IMAP advisory](https://vuxml.freebsd.org/freebsd/0be929a5-2e0f-11f1-88c7-00a098b42aeb.html))
and Expat 2.8.4
([Unicode advisory](https://vuxml.freebsd.org/freebsd/7fed71c4-be3a-11f1-ab8d-00a0980083d7.html)).
The audit names none of the selected four runtime packages. This observation is
not a security-clean builder claim, blanket waiver or new product dependency.
The fixture controller runs on the host using hashlib/json/pathlib/re/shlex/
subprocess; guest Python is not used by these SQL probes. Host/CI Python disposition
remains [Core #76](https://github.com/gonz0w/aervium-core/issues/76), with separately
reviewed baseline/dependency upkeep before reuse. No scanner suppression is added.
