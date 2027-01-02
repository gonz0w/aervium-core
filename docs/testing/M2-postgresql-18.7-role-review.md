# PostgreSQL 18.7 protected roles for Core #110

[Core #110](https://github.com/gonz0w/aervium-core/issues/110) needs
[two clean installations](../milestones/M2-bootstrap-control-plane/catalog-role-slice-test-design-v1.md)
before role qualification. This review uses source at `85c44b70` and the
portable full-reader checks in `71035103`. Keep RS01 open.
The archived PostgreSQL source matched the [18.7 lock](../milestones/M2-bootstrap-control-plane/dependency-postgresql-18.7-source-lock.json), 23,155,657 bytes,
SHA-256 441dfae4280cae3e0425e5f876f80559fb0731c140f1aae22b3e5a54d0411bfd.
The references below describe upstream source. Installed packages, effective
permissions, query results and cleanup require native evidence.

## Expected clean observations

The native fixture in [install.psql](../milestones/M2-bootstrap-control-plane/schema-native-fixture-v1/install.psql)
lines 10–13 creates four roles before switching roles. Only aervium_runtime
and aervium_migrator can log in. Neither aervium_storage_owner nor
aervium_bookkeeping_executor can. All four explicitly disable superuser,
inheritance, role and database creation, replication and bypass of row security.

* R01. In src/backend/commands/user.c lines 151, 380–393 and 454–455,
  an omitted limit starts at −1 and omitted expiry stores SQL null.
  Explicit infinity would take the non-null branch. In
  src/backend/catalog/system_views.sql lines 17–33 the role view exposes
  configuration from the role's database-zero row by a left join. With
  no such row, the configuration is null. Check the full eleven values
  for each name on each peer, including the full reader's bigint limit.
* R02. The fixture creator matters. In src/backend/commands/user.c lines
  530–566 a non-superuser creator gets an implicit administration grant.
  Even with inheritance and SET disabled, the new role appears as roleid.
  R02 would correctly refuse it. tools/catalog-collection.py lines 349 and
  386–387 run initdb as postgres without a username override and use
  postgres for installation. src/bin/initdb/initdb.c lines 3474–3476 and
  src/include/catalog/pg_authid.dat lines 18–24 support the bootstrap
  superuser expectation. Verify the actual creator and zero memberships
  in both directions on both installations. Preserve peer privileges.
* R03. A null R01 configuration cannot exclude database-specific settings.
  Independently check zero rows for any protected role, the fixture database
  or the global pair of zero identifiers. Keep setting values private.
  See src/include/catalog/pg_db_role_setting.h lines 37–40.

## Decisions before qualification

The admitted role design specifies 18.6. The following checks compare
against `180006`. PostgreSQL 18.7 reports `180007`, which fails each
comparison. Keep the refusal until the new target is admitted.

| Entry | Exact version check |
| --- | --- |
| Standalone role reader | [R00](../../internal/catalogroles/queries/r00.sql) |
| Disposable full reader | [S00](../../internal/catalogscope/queries/s00.sql) |
| Borrowed installed session | [installedContextSQL](../../internal/catalogscope/source_queries.go) |
| Ordinary and installer connections | [databaseIdentityPredicate](../../internal/databaseworker/database_backend.go), shared by both identity queries |
| Schema installation | [qSchemaTarget](../../internal/statecontrol/schema_install_sql.go) |

Passing SQL alone would still leave versioned artifact identities. The
[role encoder](../../internal/catalogroles/roles.go) and the
[installed candidate reader](../../internal/catalogprocess/installed_stream.go)
require the same `pg18.6-initial-four-role-v1` profile. The
[full encoder](../../internal/catalogscope/full.go) and the
[host reader](../../tools/catalog-collection.py) agree on
`pg18.6-complete-catalog-source-v1`. Do not label new bytes with old
profiles. Review query hashes, nested scope, both parsers, expected bytes
and worker builds together with the [runtime transition](M2-catalog-runtime-review-2026-12-27.md).
Keep the [C01 options decision](M2-postgresql-18.7-attribute-options-2026-12-28.md)
separate from role compatibility.

A repeated fresh cluster can allocate the same identifiers. Review a second
fixture with distinct unscoped allocation history and an independent,
private name-to-OID witness bound to each installation. Verify each protected
name changes OID, both actual peers agree on each installation and public
artifacts match across installations. Keep identifiers out of public bytes
and failures. Require positive session and fixture teardown. This review
authorizes no execution or change to the admitted design.

## Installed role pair controls

The [installed reader test](../../internal/catalogprocess/installed_role_profile_test.go)
starts with the admitted synthetic runtime vector and a matching migrator
frame. It recomputes each inner digest from the supplied slice, including
for rejected frames. Change the profile to an invented 18.7 label or the
18.6 scope label, or change the role contract from one to zero or two.
Apply each change to the first peer, the second peer and both together.
All twelve cases require a fixed refusal with no bytes or digest returned
for either peer. Agreement on an unapproved profile is insufficient.

Run `sh tools/go.sh test -race ./internal/catalogprocess -run '^TestInstalledRoleProfilePairs$' -count=1`.
Two temporary overlays removed one check at a time. Removing the profile
comparison failed exactly the six profile cases. Removing the contract
comparison failed exactly the six contract cases. The original reader
passed with both checks present. This exercises the detached role stream
only. No 18.7 profile is admitted and no server or installation is used.
