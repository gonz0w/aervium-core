# Release and Versioning Strategy

## Repository versions

Each repository versions independently with SemVer:

- `bsdcloud-core` platform release.
- `bsdcloud-console` console release.
- `bsdcloud-conformance` test-suite release.

Do not independently version every internal daemon in the core monorepo initially. A coordinated platform release is simpler to test and operate. Split release trains only when demonstrated need outweighs complexity.

## Compatibility version is separate

A software release version does not imply blanket AWS compatibility. Every release publishes:

- pinned AWS API model versions;
- supported operations/fields;
- compatibility level C0–C4;
- tested client/tool versions;
- intentional deviations/limits.

## Release channels

Recommended:

- development snapshots — no support promise;
- release candidates — upgrade/recovery/conformance validation;
- stable release — documented compatibility and support matrix.

## Release criteria

No release solely because a calendar date arrived. Required milestone/TDD gates must pass.

## Rollback

Every stateful release describes:

- whether binary rollback is safe;
- schema/data migration implications;
- required backup/snapshot point;
- mixed-version compatibility window;
- emergency downgrade steps.
