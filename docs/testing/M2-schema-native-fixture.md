# M2 initial schema native fixture — bounded evidence

Tracked by [Core #215](https://github.com/gonz0w/aervium-core/issues/215) under
[schema gate #110](https://github.com/gonz0w/aervium-core/issues/110).
Authority: [admitted manifest](../milestones/M2-bootstrap-control-plane/schema-manifest-v1.md),
[source inventory](../milestones/M2-bootstrap-control-plane/schema-source-inventory-v1.json)
and [fixture](../milestones/M2-bootstrap-control-plane/schema-native-fixture-v1/README.md).

Status: Exact final fixture candidate verification pending. Prior pilot results
are retained separately; this document does not yet claim a passing final receipt.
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

The exact final native receipt, hashes, named counts and teardown are added only
after verification. Zero-row DML proves permission enforcement, not valid durable
state/authorization/crypto/quota/audit/restore transitions. Symbolic column/constraint
observations are not the full runtime catalog baseline. Complete M01–M16 and
B/I/A/E/R/T, private ownership/startup/public/operator/crash/resource/release gates
remain open; AWS and measured AMD64 performance remain deferred.
