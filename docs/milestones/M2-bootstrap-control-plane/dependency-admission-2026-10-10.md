# M2 dependency admission — 2026-10-10

Status: Source review candidate; native deployment admission remains open.
Source review was accepted by maintainer merge of
[Core #74](https://github.com/gonz0w/aervium-core/pull/74), revision
`8e4d08948f69ea3c8ff6df796ed63a0273994b26`. The subsequent
[native deployment candidate](dependency-native-admission-2026-10-10.md) records
the bounded FreeBSD connection/privilege/removal probe and remaining review
boundary. Statements below describe this earlier source-only checkpoint;
its receipt has not been rewritten as native qualification.
Owner: @gonz0w. Design approval: [Core #72](https://github.com/gonz0w/aervium-core/pull/72),
merge `403b93d408699615ad6d2064ff3969324b7b2a6f`.
The [machine-readable receipt](dependency-source-receipt-2026-10-10.json)
contains the exact isolated probe, locks, artifact/license hashes and scan findings.
The product `go.mod`/`go.sum`, executable, service installation and public API
remain unchanged. This review does not complete dependency admission.

## Purpose, alternatives and removal boundary

The [accepted transaction ADR](../../adr/0003-m2-durable-identity-transactions.md)
selects PostgreSQL plus direct pgx for durable identity/audit transactions.
Go's standard library supplies encryption but no PostgreSQL wire driver or
crash-recoverable database. A custom journal would need separate transaction,
migration and recovery proof; an ORM adds unnecessary machinery. Direct pgx
and `pgxpool` are the candidate interface for the bounded four-connection pool.
No `database/sql` adapter, ORM, extensions, broker or secret daemon is selected.

Keep PostgreSQL-specific transactions inside the durable backend. Replacing
the driver requires backend/native tests and a reviewed lock; replacing the
database requires a new ADR, state migration and recovery evidence. Neither is
a transparent configuration toggle. Removing the durable runtime preserves
the separate ephemeral M1 command. Retained backups and independent key custody
must be accounted for before any database removal.

## Selected Go graph and security correction

The isolated probe imports `github.com/jackc/pgx/v5` and its `pgxpool` package;
it does not connect to a database or exercise authentication. With Go 1.27.2,
`go mod tidy`, `go mod download -json all` and `go mod verify` succeed using
`proxy.golang.org` and `sum.golang.org`, without toolchain auto-upgrade, workspace
overlays or replacement modules. The receipt records both h1 checksums and
independent ZIP/go.mod SHA-256 values. The pinned pgx source tag from the
[earlier research](../../program/M2-durable-identity-research.md) remains
`5e583fa7aabfa88b796292f849fc9d7d75ac159d` (`v5.11.0`).

The graph declared by pgx selects `golang.org/x/text v0.29.0`, which has
[GO-2026-5970](https://pkg.go.dev/vuln/GO-2026-5970) (invalid UTF-8 normalization
can loop) and [GO-2026-6629](https://pkg.go.dev/vuln/GO-2026-6629) (crafted
Nickname transformation can panic). Their fixes are v0.39.0 and v0.41.0.
Both affected packages are imported by the driver graph. The import-only probe
does not prove either vulnerable symbol is reachable in an eventual backend;
that absence is not a reason to adopt the known-affected version.

The review candidate explicitly selects **x/text v0.41.0**. Minimal version
selection also advances x/sync to v0.22.0, x/tools to v0.48.0 and x/mod to
v0.38.0. This is a proposed source lock for admission, not a product module bump.

| Runtime module in the probe | Selected version | SPDX license | Responsibility / maintainer |
| --- | --- | --- | --- |
| github.com/jackc/pgx/v5 | v5.11.0 | MIT | Driver/protocol; Jack Christensen and pgx contributors |
| github.com/jackc/pgpassfile | v1.0.0 | MIT | Driver's password-file parser; jackc project |
| github.com/jackc/pgservicefile | v0.0.0-20240606120523-5a60cdf6a761 | MIT | Driver's service-file parser; jackc project |
| github.com/jackc/puddle/v2 | v2.2.2 | MIT | Pool machinery; jackc project |
| golang.org/x/sync | v0.22.0 | BSD-3-Clause | Pool synchronization; Go Authors |
| golang.org/x/text | v0.41.0 | BSD-3-Clause | Text normalization/authentication support; Go Authors |

The other nine selected modules are go-spew, kr/pretty, go-difflib, objx,
testify, x/mod, x/tools, check.v1 and yaml.v3. They are graph entries, not
runtime imports in this probe. Their pinned versions and license/notice hashes
are included in the receipt. Licenses are ISC, MIT, BSD-2-Clause, BSD-3-Clause,
and **MIT AND Apache-2.0** for yaml.v3's differently licensed files. Do not
describe YAML's license as an alternative choice. Go modules' PATENTS files
and YAML's NOTICE are also recorded. Preserve applicable notices in any future
source/binary distribution; this source receipt is not a distribution manifest.

`govulncheck v1.8.0` module and symbol scans use the official database timestamp
**2026-10-08T22:31:09Z**. The declared graph has the two module findings above;
the corrected candidate has **zero module findings**. The candidate symbol
scan also has zero findings, limited to this import-only probe. Scanner exit
status alone was not used: the JSON finding records were inspected. Re-scan
the actual implementation and effective native package graph before admission;
this dated result does not guarantee future absence of vulnerabilities.

CGO-disabled amd64 cross-builds pass for Darwin, FreeBSD and OpenBSD with the
same six external runtime modules. Binaries were hashed but not executed.
This establishes build compatibility only. Native connection, privilege,
failure and recovery behavior remain untested. The driver advertises stable
v5 semantic versioning in its [primary repository](https://github.com/jackc/pgx);
updates require the same admission and backend tests, not an unbounded latest pin.

## Connection configuration admission

The verified [pgconn configuration source](https://github.com/jackc/pgx/blob/5e583fa7aabfa88b796292f849fc9d7d75ac159d/pgconn/config.go)
reads PG environment variables and can read service/password/TLS files.
Its connection-string key allowlist explicitly does **not** restrict environment
or built-in defaults. An explicit socket host or an allowlisted DSN alone is
therefore insufficient for the approved no-implicit-fallback boundary.

Before integration, review a construction path that rejects inherited PG
configuration, suppresses home-directory/service/password-file discovery,
sets the one admitted Unix socket/database/role, removes host/TLS fallbacks,
and bounds runtime parameters, connection count and deadlines. Prove this with
hostile PG environment and file fixtures, unexpected network dial rejection,
peer identity mismatch and redacted errors. Do not mutate process-wide
environment while handlers run or accept an arbitrary operator-supplied DSN.
The parser dependencies remain in the binary even when their ambient behavior
is disabled; source admission cannot claim they have been removed.

## PostgreSQL and FreeBSD packaging

PostgreSQL **18.6**, SPDX `PostgreSQL`, is maintained by PGDG; the port maintainer
is `pgsql@FreeBSD.org`. The earlier receipt verifies the 22,632,314-byte source
archive, SHA-256 `555610c24d53e4316da5b7d3fc25c279d96856d5e0e23ee308c328c5fa881d9f`,
against the publisher checksum and pinned FreeBSD distinfo. No publisher
signature or native package artifact has been verified here. The
[18-series security index](https://www.postgresql.org/support/security/18/)
was refreshed on this date; its listed fixes include 18.6. The
[18.6 release notes](https://www.postgresql.org/docs/18/release-18-6.html)
include client-side dump/restore fixes, so admitting only the server would be
insufficient. A full installed-graph advisory review is still required.

The receipt verifies **26 source files** across postgresql18-server/client plus
the included postgresql19-server Makefile at ports commit
`60c44ec8a907bb79b51fc6efb48ea2b7ed4c5d1e`. The shared recipe does not select
PostgreSQL 19. It does introduce additional dependency cost: server ICU is
unconditional; defaults include SSL, LLVM, XML, LZ4 and ZSTD. Client builds
also require documentation/XML tooling independently of the DOCS option.
This source subset does not lock the ports framework or transitive packages.

For the first disposable FreeBSD admission probe, evaluate server **SSL** and
client **SSL + LIBEDIT**, with other available options off. LIBEDIT avoids the
readline fallback; disabling server LLVM/XML/LZ4/ZSTD reduces unused machinery.
ICU remains. Prefer base OpenSSL and base timezone data where the effective
ports configuration allows it. These are intended build options, not observed
package options: do not claim a repository's default packages match them.
Record the effective framework settings and actual transitive artifacts before
accepting or revising this candidate.

## Native admission work still required

Use a fresh disposable FreeBSD lab, separate from the qualified M1 images.
One bounded dependency probe is sufficient at this stage; no full IAM/STS,
client or extended-fuzz checkpoint is requested by this documentation change.
QEMU is suitable for correctness; its timings cannot qualify native AMD64 performance.

1. Capture current FreeBSD release/patch/ABI, the complete ports input or
   authenticated package repository snapshot, exact package checksums and all
   build/runtime dependency licenses/advisories. Record `pg_config`, effective
   options and linked libraries; distinguish base libraries from port packages.
2. Verify the port's postgres service account (recipe UID 770), installation
   scripts and rc behavior. Admit an explicit private cluster, socket directory
   and Aervium state/key/profile paths with observed ownership and permissions;
   do not use a shared/default database cluster or a world-accessible socket.
3. Keep postgres as database owner and the Aervium writer as a distinct OS
   identity. Admit explicit peer mapping for the runtime DB role with no
   superuser, role/database creation or DDL. Use a separate offline migrator
   privilege boundary. Demonstrate denied wrong-user/role and network paths.
4. Verify required flush settings and bounded transaction/counter/export
   connection capacity. Exercise the corrected driver against the native
   server, including cancellation and connection failure. This is dependency
   interoperability evidence, not the later M2 persistence qualification.
5. Admit exact pg_dump/pg_restore versions, options and least-privilege restore
   behavior before executing a dump. Review manifests and MAC/envelope vectors
   with the initial schema/config/CLI contract before product writes.
6. Probe removal in the disposable lab: stop writer/database, disable the
   admitted rc service, inventory dependent packages, and remove only that
   lab's packages/service mappings. Preserve data/backups and separate keys
   until their disposition is explicitly authorized. Verify no listener/process
   remains and that reinstall/recovery follows the reviewed procedure.

The [FreeBSD handbook](https://docs.freebsd.org/en/books/handbook/ports/)
describes package/ports management. The pinned rc/installation sources in the
receipt supply review inputs; they are not permission to install on the host.
OpenBSD's existing ephemeral developer compatibility remains required; this
candidate does not claim an OpenBSD durable deployment from a cross-build.

## Review disposition

Reviewing this change accepts the corrected source-lock candidate and records
the previously approved design in its active milestone location. It does not
waive the native artifact/operational or exact-format gates above. The next
deliverable is the isolated native admission receipt and initial format review;
only then introduce the dependent durable product code. M1 personal testing,
AWS reference and dedicated performance retain their existing dispositions.
