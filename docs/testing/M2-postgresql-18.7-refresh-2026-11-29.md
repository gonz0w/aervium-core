# PostgreSQL 18.7 source refresh for the FreeBSD descriptor campaign

**Review state:** source inputs verified. The custom runtime archives and their
installed verification evidence are pending a separately approved FreeBSD build.
The descriptor campaign remains blocked at its final audit gate.

## Trigger

The sole approved campaign for [Core PR #392](https://github.com/gonz0w/aervium-core/pull/392)
booted the disposable guest, updated it to matching FreeBSD 15.1-RELEASE-p7
kernel and userland, and passed archive and installed-library checks. The
final full package audit at 2026-11-29T15:57:38Z exited 1 with two findings
in two packages, `postgresql18-client-18.6` and `postgresql18-server-18.6`.
The exact descriptor binary was never staged or executed. All six cases were
NOT_RUN. Independent teardown confirmed no owned VM or SSH process, closed
loopback transport, removed temporary authentication, unchanged baseline
and unchanged source and artifact.

The final audit used VuXML SHA-256
`0461d9c8a7a961d347eeea7638bff463074478e80f7bdaeddc7231900b679329`.
Private worker receipt SHA-256
`98e092621475c8cb0fff4c8f1eaf285174530a47ca78375244626fe94d74ab29`.
Private campaign receipt SHA-256
`ce6faa641e079eb4c2107b0bb0a30ce62684421292b8cae309c845143f4e890d`.

## Source selection and rejected substitute

[FreeBSD VuXML](https://vuxml.freebsd.org/freebsd/1a672925-de93-11f1-9824-6cc21735f730.html)
lists both 18.x packages below 18.7 as affected.
[PostgreSQL 18.7](https://www.postgresql.org/docs/18/release-18-7.html) is the
upstream correction. The [18.7 source lock](../milestones/M2-bootstrap-control-plane/dependency-postgresql-18.7-source-lock.json)
pins the exact FreeBSD Ports commit and tree, the 18.7 source archive, and the
selected recipe files, including the shared PostgreSQL 19 port makefile used
by the 18.7 port. The downloaded 23,155,657-byte upstream archive matched
Ports `distinfo` by size and SHA-256.

The two stock FreeBSD/amd64 18.7 archive manifests were read locally as data.
The stock client switches from libedit to readline and adds gettext and
Zstandard; the stock server adds gettext, LLVM, XML, LZ4 and Zstandard.
These are different packages from the admitted custom runtime. Their hashes
and manifest comparison in the source lock are rejection evidence only.
Stock or unbuilt custom package hashes cannot stand in for installed evidence.

## Remaining work before a runtime pin can be reviewed

1. In a separately approved disposable FreeBSD/amd64 package-build
   environment, verify the complete locked Ports tree and source archive.
   Start from the
   [admitted custom profile](../milestones/M2-bootstrap-control-plane/dependency-native-admission-2026-10-10.md).
   Select base OpenSSL. Enable SSL and client LIBEDIT, and disable DEBUG,
   DOCS, DTRACE, GSSAPI, LDAP, LLVM, LZ4, NLS, OPTIMIZED_CFLAGS, PAM,
   TZDATA, XML and ZSTD where the port exposes them. Keep the server's
   unconditional ICU dependency. Verify actual options and dependency
   closure with private Ports options, work and package directories.
2. Produce and hash both custom package archives. Record the input and
   output provenance, effective configuration, archive manifests and
   notices. Check actual installed executable and library hashes and a
   fresh full installed-package audit in an approved fixture before
   proposing runtime admission. Keep ICU and libedit pins unchanged
   unless the new evidence requires a separately reviewed change. Keep
   the historical 18.6 receipt immutable.
3. Review the new archive, executable and library pins at the descriptor
   campaign's preparation boundary. The builder is part of the descriptor
   binary's bound source inventory, so a change to it also requires two
   clean matching builds and a new signed candidate receipt. The separate
   PostgreSQL holder and installed-catalog contracts retain their own
   native admission gates. Require review, merge and fresh approval
   before invoking the descriptor campaign again.

This patch pins sources for the replacement package build. It changes no
active package, binary, audit rule or qualification gate.
