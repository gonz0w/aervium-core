# Complete catalog/installed continuity source checks

The [installed composition](../milestones/M2-bootstrap-control-plane/catalog-installed-composition-source-v1.md)
connects all ten descriptor families, fixed typed transport profiles, selected
installed target binding and the original-connection C13 source path. This closes
ordinary implementation gaps in source, not native acceptance or durable readiness.

Inspected public-metadata race tests cover all fixed query families, semantic
refusals/cross-links, canonical encoding of both descriptors, every36-query
cancellation boundary, no output on unknown cleanup and borrowed-session ownership.
Pure C13 tests drive the actual private begin/rediscover/compare/pre-use/finish
methods through intercepted database links. They cover same-count replacement,
full-descriptor drift, lost snapshots, expired spans, uncertain rollback, refusal
to replay failed attempts, null expected profile and epoch accounting order.
Fixed response-profile tests exercise the existing pre-decode framer and reject
hostile lengths/counts before any driver-facing byte.

The complete invented JSON test fixture contains public schema/role/catalog
metadata only and is never read by production. Its notice explicitly denies native
profile/authority status. The optional `TestFullPureExportPublicFixture` regenerates
that fixture only with the explicit AERVIUM_PUBLIC_SOURCE_FIXTURE=1 test flag;
it executes no SQL or private/native operation. An independent standard-library
encoder also agrees with the complete canonical descriptor. Historical failed
source/test/review runs remain retained with their corrections.

Focused selections:

```sh
sh tools/go.sh test -race -count=1 \
  -run '^(TestScopePure|TestFunctionPure|TestRelationPure|TestProjectionPure|TestPrivilegePure|TestStructurePure|TestFullPure)' \
  ./internal/catalogscope
sh tools/go.sh test -count=1 -run '^TestCatalogInstalledPure' ./internal/databaseworker
sh tools/go.sh test -race -count=1 -run '^TestFullQualificationPure' \
  ./internal/catalogwire ./internal/catalogworker
sh tools/go.sh test -count=1 -run '^TestFullInstalledPure' ./internal/catalogprocess
```

C13's complete positive in-memory transcript is run with ordinary instrumentation
under its actual five-second span; the source-family selection separately uses the
race detector. No timeout or native gate is enlarged for a fixture. Static/build/
vulnerability/security checks and FreeBSD compilation are source evidence only;
crossbuilt artifacts are never installed/executed. Required aggregate tests and
CI remain held, so these focused checks cannot replace required final gates.

The complete qualifier is a distinct fixed profile; pure checks do not run its
SQL worker. Its source/build bindings and the installed database-worker pin are
recorded in the linked composition. Executable native controller/owner/observer
entries are still missing, separate from the native evidence that would qualify
them. No launch manifest is fabricated for those absent binaries.

Still unrun: PostgreSQL syntax/actual-role visibility, two independent native
installations with different OIDs, real catalog/deparse/provenance/resource limits,
native child/server/pipe/custody cleanup, actual provisioning/start/restart and
SDK/Console/browser acceptance. Compiled expected bytes remain nil, native baseline
null and activation false. No held execution, publication or consumed diagnostic
is authorized by this source report.
