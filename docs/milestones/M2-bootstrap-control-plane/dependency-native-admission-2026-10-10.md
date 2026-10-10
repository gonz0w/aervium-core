# M2 native dependency admission — 2026-10-10

Status: Accepted native dependency admission, owner @gonz0w. This completes the bounded native
dependency probe requested by [issue #75](https://github.com/gonz0w/aervium-core/issues/75).
Accepted by maintainer merge of [Core #77](https://github.com/gonz0w/aervium-core/pull/77),
revision `831a88e9e45a109f4ba609f48bf44d0a9c027d60`, 2026-10-10. The receipt retains
its original pre-review status and observations; this acceptance does not change
its dated evidence or qualify persistent formats/host Python tooling.
Acceptance includes the ICU notice review below.
The [source admission](dependency-admission-2026-10-10.md) and
[native receipt](dependency-native-receipt-2026-10-10.json) retain separate evidence.
Product modules, executables and persistent formats are unchanged.

## Exact candidate and provenance

A fresh disposable QEMU TCG FreeBSD/amd64 snapshot used four CPUs and 4096 MiB.
The pinned 15.1 builder image was checked before boot and after teardown.
Authenticated pkgbase updates followed by a reboot produced kernel, running
kernel and userland **15.1-RELEASE-p4**, ABI `FreeBSD:15:amd64`, OS version
`1501000`. The snapshot and its private bootstrap credential were discarded;
the baseline image remained byte-identical. This run does not measure native
AMD64 performance or qualify an OpenBSD durable deployment.

The complete ports Git input is commit
`60c44ec8a907bb79b51fc6efb48ea2b7ed4c5d1e`, tree
`baaf2db7a179ff19e7e1d7ec6eab9314db1cd98c`. Its compressed `git archive`
SHA-256 is `4e1dff82dd001a1633c172f5d37781180e2c12fe7080253e7455ffd41e4e76ed`.
Host and guest digests match. PostgreSQL's 18.6 source archive matches the
publisher/distinfo digest from the accepted source review. Custom client and
server packages were compiled in the native VM and installed from their exact
local archives; these archives have no publisher signature.

Stock PostgreSQL packages had different options and were not installed for the
probe. The observed client enables **SSL and LIBEDIT**; the server enables
**SSL**, with ICU unconditional. All other available options are off. Effective
configure arguments confirm base OpenSSL, base timezone data, no LLVM, XML,
LZ4 or ZSTD server support. The client `pg_config` says `--without-icu`; the
separate server configure record says `--with-icu`. Do not infer server options
solely from client metadata.

| Port runtime package | Version | License / maintainer | Boundary |
| --- | --- | --- | --- |
| postgresql18-client | 18.6 | PostgreSQL; pgsql@FreeBSD.org | libpq, psql, dump/restore utilities |
| postgresql18-server | 18.6 | PostgreSQL; pgsql@FreeBSD.org | private database and rc profile |
| libedit | 3.1.20260512,1 | BSD-2-Clause; osa@FreeBSD.org | client line editing |
| icu | 76.1,1 | Unicode-3.0 plus bundled notices; office@FreeBSD.org | server Unicode support |

The server depends on the client and ICU; the client depends on libedit.
ICU/libedit introduce no further port runtime dependencies. Nineteen observed
shared libraries are individually hashed and attributed to these packages or
FreeBSD base packages. This includes base C/C++, OpenSSL, ncurses, zlib and
libexecinfo. Installed runtime files pass `pkg check -s` after reinstall.

The receipt records 98 authenticated repository input archives, two custom
PostgreSQL archives, exact options, compiler, repository configuration/catalog
and signing-fingerprint hashes, installed inventories and 83 notice-file hashes.
FreeBSD's ports and pkgbase repositories used pkg fingerprint verification;
no signature override was used. ICU/libedit repository build annotations refer
to their own packaging commits, not the custom PostgreSQL ports commit. Input
archives, full notices/catalogs and private logs are retained locally; no
database dump, credential or private key is committed.

## Build cost and license review

Client builds require documentation/XML tooling even with DOCS off. The direct
build inputs were ICU, libedit, gmake, bison, perl5, pkgconf, docbook-xml,
docbook-xsl, libxml2 and libxslt; their exact 23-package recursive graph is in
the receipt.
GNU GPL/LGPL build tools, readline pulled by libxml2, OASIS/DocBook notices and
other inherited builder packages are recorded separately from the four-package
runtime. Turning off a PostgreSQL option does not eliminate all builder cost.
The installed builder inventory is not a proposed product distribution.

The port labels ICU's license `ICU`. Its packaged full `ICU` notice matches
the [upstream release-76-1 LICENSE](https://github.com/unicode-org/icu/blob/release-76-1/LICENSE),
SHA-256 `01edac20612b1e590c1c1cfb02b7218c6adc7b0a944eda7a1e03aeee10725aed`.
The notice begins with Unicode-3.0 and retains legacy ICU and bundled third-party
terms. Dictionary/data, Google double-conversion, JSON and build-helper notices
must not be flattened to one permissive license label. The receipt records
`Unicode-3.0` plus `LicenseRef-ICU-bundled-notices` as review identifiers, not a
claim that every file has the same SPDX license. The one-line packaged `LICENSE`
summary is not the complete notice.

Under the [dependency policy](../../engineering/dependency-policy.md), the
maintainer must explicitly review these full upstream/package notices when
accepting this candidate. Retain applicable notices for later distribution;
review a separate distribution manifest before shipping base packages, build
tools or their artifacts. This admission does not establish universal license
compatibility or authorize redistributing the builder.

## Private service and privilege boundary

The port creates postgres UID/GID 770. A dedicated rc profile selects the fresh
lab cluster, with separate OS identities for the writer and offline migrator.
Observed data-directory ownership is `postgres:postgres`, mode 0700. The socket
directory is `postgres:aerviumdb`, mode 0750; the socket is mode 0770. Aervium
state, empty key and profiling directories are owned by aervium, mode 0700.
No wrapping/signing key is generated by this dependency probe.

`listen_addresses=''` admits only the private Unix socket. Explicit peer maps
bind `aervium` to `aervium_runtime` and `aervium_migrate` to `aervium_migrator`;
all other local/network paths reject. The runtime role has table DML grants,
no superuser/create-role/create-database privileges and no DDL. The migrator
owns only its fixture database/schema. Database ownership remains distinct
from the runtime identity. A wrong-user fixture shares the socket group so
the rejection proves peer authentication rather than only filesystem denial.
[PostgreSQL peer authentication](https://www.postgresql.org/docs/18/auth-peer.html)
supplies the OS-identity binding.

The isolated pgx probe uses the accepted corrected source lock with Go 1.27.2.
It rejects inherited PG variables before parsing, explicitly selects the
private socket/database/role, uses `/dev/null` for password-file discovery,
clears fallbacks, bounds runtime parameters and permits only one Unix dial
address. Its exact source, module lock, binary and scans are in the receipt.
These are lab fixture contracts. Product config/CLI formats and hostile file
fixture coverage must still be reviewed and implemented before first use.

## Focused observations

Fifteen distinct named checks pass, with 29 true observations across ten phases.
The seven normal-runtime checks repeat after restart and exact-package reinstall.

| Observation | Passing evidence |
| --- | --- |
| Peer connection and role | expected runtime user/database and restricted role flags |
| Required flush settings | fsync, full_page_writes and synchronous_commit are on |
| DDL rejection | SQLSTATE 42501 |
| Transaction rollback | actual insert/rollback leaves the fixture empty |
| Cancellation | 250 ms deadline cancels pg_sleep; pool remains usable |
| Pool bound | four held connections; fifth acquisition reaches its deadline |
| Socket protection | runtime cannot create a socket-directory file |
| Wrong peer | SQLSTATE 28000 from a different OS user |
| Ambient configuration | hostile PGSERVICE/PGSERVICEFILE rejected before parsing |
| Network and outage | TCP connection and stopped-database connection fail |
| Restart/reinstall | all seven runtime checks pass again |
| Dump/restore | non-superuser migrator restores one synthetic integer row |
| Removal | no postgres process/socket/binaries; pg_control and private paths retained |

The dump uses custom format, a selected fixture schema, no owner/ACL restoration,
no password prompt and an explicit socket/role. Restore targets a fresh private
fixture database with `--single-transaction --exit-on-error --no-owner --no-acl`.
The resulting count/value is `1|42`. PostgreSQL's
[pg_dump](https://www.postgresql.org/docs/18/app-pgdump.html) and
[pg_restore](https://www.postgresql.org/docs/18/app-pgrestore.html) document these
options. This does not test M2 backup authentication, authority reset, keys or
restoring an untrusted dump.

Removal stops the database and disables its rc profile, removes only the lab's
client/server packages, checks unchanged pg_control and retained empty key paths,
then reinstalls the same two local archives. It does not authorize deleting
data/backups/keys. After the repeat checks, the database is stopped, the profile
disabled and the disposable VM torn down. A product removal workflow must also
stop its writer and revoke/remove its own mappings under the approved contract.

## Advisory results and failed attempts

Final `pkg audit -F` reports **0 problems in 0 packages**, with its exact VuXML
digest recorded. Source and final native-probe binary `govulncheck v1.8.0`
symbol scans report zero findings against the official database timestamp
**2026-10-08T22:31:09Z**. These are dated evidence, not future security guarantees.
The [pkg audit manual](https://man.freebsd.org/cgi/man.cgi?query=pkg-audit&sektion=8&format=html)
describes the package/advisory check.

The inherited builder initially had Python/Expat findings. Expat was upgraded
from 2.8.4 to 2.8.5; Python 3.12.14_1 still had CVE-2025-15366 and
CVE-2025-15367. Removing inherited Python 3.12 and its reverse dependencies,
then using Python 3.14.7 for metadata collection still produced the poplib finding.
The collector did not import poplib; Python 3.14 was removed before the final
audit. These failed audit attempts are retained. They do not qualify host/CI
Python tooling, tracked separately in [issue #76](https://github.com/gonz0w/aervium-core/issues/76)
with [VuXML](https://vuxml.freebsd.org/freebsd/6d3488ae-2e0f-11f1-88c7-00a098b42aeb.html)
and [upstream disposition](https://github.com/python/cpython/pull/143924).

The first server build was deliberately interrupted when the port ignored the
requested job setting. It has exit 1 and is not passing evidence. A later command
explicitly selected `MAKE_CMD=/usr/local/bin/gmake -j4`, reused the same build
objects and finished successfully. The client was built serially. Exact commands,
options and failed/successful job records are retained; no clean-from-scratch
parallel build or performance claim is made. A new source rebuild must use the
recorded recipe/settings and repeat the focused checks; timestamps mean these
observed package hashes are not a promise of reproducible package bytes.

## Repository validation and next gate

`make check lint test secrets` passes: repository/link/pin checks, ShellCheck,
actionlint, all 68 foundation tests and Gitleaks. JSON checks verify the source
lock, scan finding counts, retained archive hashes and 15/29/10 case inventory.
This documentation-only PR does not request another full IAM/STS/fuzz checkpoint.

After maintainer acceptance, review the exact key-file/envelope, initial database
schema, backup manifest and configuration/CLI version contracts. Then implement
and test the isolated key-file and offline provisioning boundary before durable
listeners. The 12 requirements and 26 acceptance scenarios still need product
implementation and qualification.
This run does not close M1/M2 acceptance or change the deferred AWS comparison
and native AMD64 measured-performance decisions.
