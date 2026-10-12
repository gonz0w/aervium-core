# M2 disposable initial schema fixture v1

Bounded implementation/qualification: [Core #215](https://github.com/gonz0w/aervium-core/issues/215),
under [schema admission #110](https://github.com/gonz0w/aervium-core/issues/110).
Authority: [admitted manifest](../schema-manifest-v1.md),
[source inventory](../schema-source-inventory-v1.json),
[planned M01–M16](../schema-manifest-test-design-v1.md) and the admitted B/I/A/E/R/T
contracts. This directory is a native qualification fixture, **not a product
installer, operator CLI, runtime startup validator or deployment recipe**.

`install.psql` contains all eighteen admitted tables, both explicit indexes and
the two exact SQL function bodies. It materializes actual creator roles, global
default revocation, temporary creation rights, exact schema/table/column/function
grants and immutable all-v1 source metadata in one explicit transaction. Existing
roles or objects fail; there is no IF NOT EXISTS, arbitrary DROP/repair or rerun
that overwrites an installation. A failure is not permission to reset live state.
The fixture database is created beforehand by its separately trusted disposable
cluster administrator, who remains its owner. No login becomes schema/database
owner or inherits an implementation owner.

The source descriptor SHA-256 is
`3dc3fc8cf89d01876cbb688bd6e4e9fc52238e06e62299fb03b54b23490090d8`.
Each CREATE declaration is copied byte-for-byte from that descriptor's admitted
Git source, including function body whitespace. Exact grant lists follow its
login privilege entries and the manifest's narrow executor grants. No ORM,
new Go module/driver, application extension, migration version or generated key
is introduced. The only installed data is immutable manifest metadata; later
probe rows are clearly synthetic bookkeeping metadata, not provisioned authority.

## Narrow native execution

Use only a fresh isolated, disposable, checksum-verified FreeBSD guest, admitted
PostgreSQL 18.6 archives and private Unix socket. The dated
[evidence](../../../testing/M2-schema-native-fixture.md) records the actual run,
source hashes, selected native package/patch provenance and limitations.
No live database or host service may be used for this fixture.

The fixture controller uses the existing trusted root SSH connection to that
loopback-only disposable guest; every database connection runs via a fixed OS
identity: postgres, aervium or aervium_migrate. The wrong-peer control uses
an OS identity with socket group access but no matching peer map. Explicit
`psql -X -w`, empty environment, `/dev/null` password-file selection, fixed role,
database, socket and port prevent ambient client configuration from replacing
the fixture target. The administrator sets up the guest's peer mappings, native
paths and empty fixture database separately; the probe never starts a service.

After isolated installation, run the stdlib-only host controller with the
reviewed disposable SSH configuration and admitted descriptor:

```sh
python3 verify.py --ssh-config /absolute/disposable-lab/ssh_config \
  --inventory ../schema-source-inventory-v1.json \
  --output /absolute/private-audit/native-fixture.json
```

The controller refuses an existing receipt/journal and records one sequential
SQL connection at a time, named outcomes and redacted error classifications.
Normal SQL permission failures require the actual reported SQLSTATE 42501.
Libpq's psql startup peer error does not expose SQLSTATE in this interface;
the wrong-peer observation records its explicit client error category instead.
It must not manufacture SQLSTATE 28000 from knowledge of the protocol.

Actual zero-row INSERT/DELETE/column UPDATE statements exercise permission
checks across every admitted table, together with exhaustive effective ACL and
grant-option comparisons. They deliberately do not claim valid row transition,
authorization, crypto, quota, audit or restore behavior. Four synthetic bookkeeping
relations then exercise FOR UPDATE, confirmed reservation ordinal, missing/null
binding, exact time advance/equality/regression/invalid-pair handling, direct
write/history/manifest denials and the encryption-attempt cap. Setting the cap is
explicit trusted administrator fault injection, never an application reset.
No signing secret, wrapping key, TLS certificate or Aervium listener is created.

The retained symbolic column/constraint observation is a receipt artifact. It is
**not** a complete normalized runtime catalog baseline: function/role/ACL flags
are separately probed, and full descriptor semantics/drift/locking/bounds remain
open. It does not replace the deliberately null native baseline in the source
inventory. Passing this fixture refines M01/M03/M05/M06/M07/M09 subsets and
bookkeeping SQL subsets; it cannot mark all M01–M16 or B/I/A/E/R/T cases passed.

## Remaining gates and cleanup

Keep failed attempts with exact controller hashes and redacted reasons. Stop the
fixture database, verify process/socket absence, discard the guest and its
rotated SSH key, and recheck the untouched baseline image checksum. The four
runtime packages and guest changes disappear with the snapshot; no service is
enabled on the host. QEMU TCG native correctness does not qualify measured AMD64
performance, physical power-loss durability or OpenBSD durable deployment.

Review this exact SQL/fixture evidence before reuse. Product installation needs
#111 initialization/ownership/unknown-commit recovery and exact operator delivery
admission. Full startup catalog/ACL/version checks and drift/resource/private
lifetime composition remain #110/#108/#112/#106/#107; public/operator/backup/
restore/rotation/upgrade/release gates remain separate. AWS and measured AMD64
performance stay deferred. No new Actions or paid tracking/runtime dependency.
