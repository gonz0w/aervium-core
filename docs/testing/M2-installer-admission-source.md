# M2 installer custody source integration

The [source contract](../milestones/M2-bootstrap-control-plane/installer-admission-source-v1.md)
adds a separate original-root configuration/target/environment-lock lifetime.
It reuses concrete native source holders while preserving writer/migrator root
refusal. The original signed database-worker checkpoint remains available on
`codex/database-worker-source-20261022`; the continuation is isolated on
`codex/installer-root-source-20261022`.

## Selected non-operational verification

Only inspected pure tests run. `TestInstallerStoragePure*` uses in-memory credential
snapshots and resource counters with the real shared lifetime. It does not invoke
kernel credential queries, file/lock operations, helpers, children, SQL, keys or
operator actions. Coverage includes PG inheritance and mixed-root rejection before
acquisition; unchanged original groups before/after source work; cancellation at
lock completion; partial/Busy cleanup; shared terminal copies; original lock-last
release; and sticky shutdown/ownership retention after uncertain close.

A retained-config replacement regression failed against the initial placement
and passes after freezing the selection before the first post-open callback.
The failed local log remains retained. Restoration never revives a copied prefix.

Private cluster-format tests use only synthetic byte arrays. They validate the
pinned PostgreSQL control identifier format and PID-file grammar, reject incomplete/corrupt/
foreign input, and distinguish mutable checkpoint content from stable cluster
identity. Deferred backend/storage settings in the byte vectors are not compatible
installation fixtures. They perform no native collection and grant no process authority.

Focused commands:

- `sh tools/go.sh test -race ./internal/keycustody -run '^TestInstallerStoragePure' -count=1`
- `sh tools/go.sh test -race ./internal/installerbinding -run '^TestClusterFormatPure' -count=1`
- `sh tools/go-checks.sh` for source-only host/FreeBSD build, vet, static analysis and scanners
- `GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh test -c ./internal/keycustody -o .tools/installer-owner-freebsd.test`
- FreeBSD installerbinding test cross-compilation, without executing the output
- `PYTHONDONTWRITEBYTECODE=1 make check lint secrets`

Actual outcomes, candidate/tree and independent review are retained in the local
delivery record. No selected check replaces a required aggregate or native gate.

## Held and incomplete

Four earlier Conformance fixture groups have unverified retirement and no retained
original identities. Aggregate fixtures, `make test`, full `tools/go-quality.sh`,
required CI and branch/PR publication remain HELD. No unknown process cleanup,
reboot, evidence reset or successor C0 execution is authorized or attempted.

No native collector, product child or database is executed. FreeBSD source checks
and cross-compilation qualify no actual credentials, FS/ACL/lock, source replacement,
postmaster/start/cluster/auth provenance or cleanup behavior. This local custody
prefix and the supplied-byte parsers stop before DB/key/command authority.
Complete native collector/auth/worker composition, catalog/state persistence,
restart loading, steady service lifetime and full provision/identity/restart
acceptance remain open. No new major trust choice is silently adopted.

The [native collector/worker continuation](M2-installer-native-composition.md) now
implements the next source connection, preserving this checkpoint and all native/
loaded-policy/catalog/durable and aggregate/publication gates.
