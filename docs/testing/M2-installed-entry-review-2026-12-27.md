# Installed controller entry review for Core #110

This is a source review for [#110](https://github.com/gonz0w/aervium-core/issues/110)
under [LC03–LC05](../milestones/M2-bootstrap-control-plane/catalog-installed-fixture-custody-v1.md).
It covers the root controller boundary. Independent loader, SSH, worker and
installed descriptor evidence is still missing. No guest execution, admission,
database access or baseline change follows from this review.

## What the host can reject

[Collection](../../tools/catalog-collection.py) requires the reviewed login
shell at `/bin/sh`. Hashing that file alone leaves the account selection
unchecked. Check the public `/etc/passwd` before setup changes the accounts,
after those changes before initialization, and again before removing the
setup key. Require a bounded regular file with one link, root ownership,
group zero and mode 0644. Require one root record with the public placeholder,
zero IDs, home `/root` and the exact shell. Preserve the input stream for SQL
or the new key. Leave the shell unchanged on mismatch. Do not query private
account databases or infer an effective login from a public record.

During key transition, fail if the configuration dump command fails, even if
it printed a complete set of expected values. Validate its output separately
and require Unix socket forwarding disabled alongside TCP, agent and X11
forwarding. The setup key is already revoked at this point. Failure must
withhold the collection key and return to outer teardown.

[Portable tests](../../tools/tests/test_catalog_collection.py) parse the two
scripts without executing them. They exercise isolated predicates with invented
public text, simulated FreeBSD stat results and a fake configuration producer.
Failures cover duplicate or changed identities, metadata and command failures,
missing and duplicated policy lines, extra users, accepted environment and
forwarding drift. These checks cannot establish what the installed SSH daemon
accepted or executed.

## Source-derived SSH expectations

FreeBSD releng/15.1 [session handling](https://github.com/freebsd/freebsd-src/blob/3eb35a58c777061124012cd868fda7e47771c022/crypto/openssh/session.c#L392-L500)
defines USE_PIPES and attaches three pipe ends to 0, 1 and 2 for a session
without a TTY. A [server command overrides the key command](https://github.com/freebsd/freebsd-src/blob/3eb35a58c777061124012cd868fda7e47771c022/crypto/openssh/session.c#L674-L681).
The child [closes higher descriptors](https://github.com/freebsd/freebsd-src/blob/3eb35a58c777061124012cd868fda7e47771c022/crypto/openssh/session.c#L1644)
and [invokes the account shell with -c](https://github.com/freebsd/freebsd-src/blob/3eb35a58c777061124012cd868fda7e47771c022/crypto/openssh/session.c#L1711-L1719).
This precedes shell, env and Go initialization. Those later stages still
require independent inspection. In particular, the [descriptor test](../milestones/M2-bootstrap-control-plane/native-fd-measurement-plan-v1.md)
uses chroot and expects a jdir row. Do not transfer its pseudo rows or
assume its runtime kqueue number for this SSH path.

Check both [default helper paths](https://github.com/freebsd/freebsd-src/blob/3eb35a58c777061124012cd868fda7e47771c022/crypto/openssh/pathnames.h#L52-L55)
in the [effective settings](https://github.com/freebsd/freebsd-src/blob/3eb35a58c777061124012cd868fda7e47771c022/crypto/openssh/servconf.c#L3309-L3351).
Require no server command override, chroot, SetEnv or AcceptEnv. Require
independent profile rows for the two helpers and loader alongside sshd,
shell and env. After setup compare all six sizes and digests before key
transition. The source snapshot alone cannot bind the shipped build.

## Offline package comparison

The [entry inventory](M2-installed-entry-review-2026-12-27.json) records
candidate files for independent review. Production collection never reads it.
The [p8 worker receipt](M2-fd-p8-observation-2026-12-27.md) binds the update
output (031) and final package list (045). Match exact package names and
versions against the FreeBSD 15 amd64 base_release_1 index. Compare archive
SHA-256 against that index and, where available, the retained update output.
All twelve archives match the signed index.

The public awskms-15 fingerprint file matched the retained copy and the
[reviewed file digest](../milestones/M2-bootstrap-control-plane/dependency-native-receipt-2026-10-10.json).
After removing the pkg signature type headers, the SHA-256 of the public
key matched that fingerprint. A direct check over raw YAML failed because
that is the wrong input. Following the [pkg verifier](https://github.com/freebsd/pkg/blob/0760dad78c688f358c039a797839dd651f4a11cd/libpkg/pkgsign_ossl.c#L137-L196),
OpenSSL verified the signature over the lowercase hexadecimal SHA-256
of packagesite.yaml without a trailing newline. This check binds the
retained index bytes. It establishes neither freshness nor a live audit.

| Archive evidence | Packages |
| --- | --- |
| Update SHA-256 and inventory match | ssh, runtime, clibs, kerberos-lib, openssl-lib, libldns |
| Inventory version match only against the guest | audit-lib, blocklist, ncurses-lib, pam-lib, tcpd, zlib |

For each of the twelve FreeBSD packages the inventory records the archive
basename and digest. Read the named regular members without installing them.
Compare SHA-256 with the package manifest. Parse the FreeBSD amd64 ELF headers
using Go 1.27.5 `debug/elf`. Start from sshd, sshd-auth, sshd-session, sh and
env. All five request `/libexec/ld-elf.so.1`. Follow each DT_NEEDED name to
one matching SONAME in the candidate library set. This yields 22 libraries.
No inspected file declares DT_RPATH or DT_RUNPATH. Seven canonical paths
overlap the [descriptor runtime](../milestones/M2-bootstrap-control-plane/dependency-fd-runtime-receipt-2026-11-29.json)
and match its sizes and hashes.

The ssh package reports 15.1p7 while runtime reports 15.1p8. A system release
string alone cannot select the bytes. Even a matching update archive cannot
prove the installed file, active helper, library mapping, dynamic loads or
login path. Resolve independent package trust and the live chain before any
profile decision.

## Evidence required before a measurement

1. Review an exact signed candidate and a separately built measurement
   harness, including reproducibility, toolchain, licensing, current advisory
   and audit checks, image, patch and package identities. Resolve each active
   SSH helper, shell, env, interpreter and library from authenticated base
   artifacts, including loader configuration, canonical paths, sizes and
   digests. Compare against independently observed loaded files. The four
   [static catalog executable pairs](M2-catalog-runtime-review-2026-12-27.md)
   provide no evidence for their predecessors.
2. Exclude setup SQL, server launch and database access from the entry
   experiment by construction. The current collection function calls SETUP
   before the key transition, so invoking it would already start a database.
   Keep the host expectation absent and the [controller primitive](../../internal/catalogprocess/full_controller_entry.go)
   empty. A separate proposal must explain how to verify the exact installed
   executable without changing its descriptor layout. A test executable's
   table cannot admit another binary.
3. Bind the original guest, pinned host key, effective restricted policy,
   positive denial of the old key, owned joins and the literal forced command.
   Establish the actual login shell, executable path, single argument, working
   directory `/`, exact three environment entries, unjailed and untainted
   state, real/effective/saved IDs and sole group zero. Refuse any discrepancy
   even when the resulting environment looks correct.
4. Derive expected ordered descriptor rows from SSH, kernel and Go runtime
   sources before observing the [native controller](../../internal/catalogprocess/full_controller_entry_freebsd_amd64.go).
   Its capture point follows FIFO, nonblocking, descriptor marking and stream
   deadline setup, before admission input. Keep the single 98,304-byte capture
   and 70-row bound including pseudo rows. Reject missing, extra, reordered
   or changed rows. File status flags cannot establish close-on-exec.
5. Preserve one second for admission including EOF and the original 30-second
   operation limit. Cover delayed startup, partial and trailing input, tighter
   deadlines and cleanup failure. Retain bounded stage evidence, joins,
   revocation, endpoint refusal and teardown outcomes without raw tables,
   paths from observations, key material or account rows. Require separate
   review and explicit authorization before any attempt.

The [p8 descriptor result](M2-fd-p8-observation-2026-12-27.md) remains scoped
to its six cases. Full runtime review and two fresh installations with distinct
role OIDs, both peer catalogs, resources and teardown remain prerequisites
for the operator comparison in [#111](https://github.com/gonz0w/aervium-core/issues/111).
