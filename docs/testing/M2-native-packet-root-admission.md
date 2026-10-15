# M2 packet root launch refusal and replacement review

Scope: Core [#270](https://github.com/gonz0w/aervium-core/issues/270) records the
actual bounded experiment; [#271](https://github.com/gonz0w/aervium-core/issues/271)
reviews explicit root launch and a replacement exact source/build/pin under #110.
Requirements: M2-STATE-002, M2-UPGRADE-002, M2-OPS-002, M2-BUDGET-001. Authority:
[LC admission stages](../milestones/M2-bootstrap-control-plane/catalog-installed-fixture-custody-v1.md),
[packet profile](../milestones/M2-bootstrap-control-plane/catalog-native-packet-profile-v1.md)
and the [exact plan](../milestones/M2-bootstrap-control-plane/native-packet-measurement-plan-v1.md).
This review retains a failed experiment and changes its pre-harness launcher;
it does not supply passing packet or installed catalog evidence.

## Actual observed result

Core [PR #269](https://github.com/gonz0w/aervium-core/pull/269) merged as
`9aa45c4c7ee195061e4dfa286010227d6a657a7d`. Its canonical tree matches reviewed
SSH-signed head `0542d5964e53f1b5647b325a98d47f96be65fc12`; GitHub verifies the
canonical signature. The fixed pin authenticated signed implementation source
`649d17451c5bd38e2598537cddf84fd734640b26`, actual source archive and reproduced
7,915,026-byte artifact, SHA-256
`22bcd131975bd7dc7bbc5e83de8356d596ffdf0a07d58b5004c37585360b0fbc`.

The [sanitized receipt](M2-native-packet-root-refusal-2026-10-15.json) records one
new disposable QEMU attempt. Initial complete inventory/integrity passed; a fresh
audit retained three findings in Python/Expat. Strict dry-run/inventory checks
preceded removal of 18 unused packages. Authenticated pkgbase patch/reboot reached
matching kernel/running/userland **15.1-RELEASE-p5**, FreeBSD:15:amd64. All four
admitted runtime archives, installed manifests, dependencies/files, linked
libraries and interpreter residue checks passed. A fresh final complete audit
returned **zero findings across 504 packages**. Identical before/after advisory
database bytes do not replace either fresh fetch; both provenance records remain.

The exact test binary ran once and exited **1**, empty stderr, with the fixed
redacted `measurement root credentials` error. Its UID/eUID, exact unordered
three-entry environment, Dir `/` and exact p5 kernel guards passed before that
line. Credential capture or the complete root profile then failed; no raw fields
or capture error were emitted. All six ABI/LIMITS/TRUNCATION/EMPTY_EOF/RIGHTS/CANCEL
cases were **NOT_RUN**. No primitive success follows from those entry guards.

Overall `passed` remains false, `packet_measurement` absent. Independent actual
VM/transport/command/reader/writer/timer/Wait joins, unchanged source/pin/binary/
baseline/runtime/signer/QEMU checks, removed temporary authentication material and
absence of only the owned loopback SSH listener passed **before** branch changes.
The private receipt hash is retained; its raw inventories/PIDs/transport paths and
keys are not published. There is no reusable preparation lease or running guest.
The [earlier generic entry refusal](M2-native-packet-entry-admission.md) remains
historical and is not rewritten into a success.

## Source-derived correction

Official FreeBSD snapshot `893c7c99b60dd500a1ad30de667713e2400de15a` supplies the
following source review; hashes are in the observation receipt. The failed
process's actual credential fields remain unknown.

- [Default groups](https://github.com/freebsd/freebsd-src/blob/893c7c99b60dd500a1ad30de667713e2400de15a/etc/group)
  include root in wheel and operator. Inheriting SSH login groups is not an exact
  single-group launch contract; this is a source-derived independent failure
  condition, not a measurement of this guest's account files or process groups.
- [Base chroot](https://github.com/freebsd/freebsd-src/blob/893c7c99b60dd500a1ad30de667713e2400de15a/usr.sbin/chroot/chroot.c)
  resolves supplied IDs, changes to/root at `/`, applies explicit setgroups,
  setgid and setuid, aborting on failure, then execs the absolute supplied command.
  Resolution attempts named lookup before numeric conversion; kernel readback
  remains mandatory rather than trusting a name or launcher exit alone.
- [Kernel group setting](https://github.com/freebsd/freebsd-src/blob/893c7c99b60dd500a1ad30de667713e2400de15a/sys/kern/kern_prot.c)
  normalizes supplementary groups and marks credential changes. The unchanged
  harness still requires untainted real/effective/saved IDs 0 and exactly group 0.
- [Exec](https://github.com/freebsd/freebsd-src/blob/893c7c99b60dd500a1ad30de667713e2400de15a/sys/kern/kern_exec.c)
  conditionally clears the historical set-ID flag for ordinary same-ID exec.
  This does not justify removing the actual taint guard or predict its result.
- [SCM_CREDS2 construction](https://github.com/freebsd/freebsd-src/blob/893c7c99b60dd500a1ad30de667713e2400de15a/sys/kern/uipc_usrreq.c)
  uses the supplementary group count/vector independently of the effective GID.
  Explicit supplementary group 0 retains the existing one-group raw oracle.

The fixed host command now starts `/usr/sbin/chroot -u 0 -g 0 -G 0 /`, then the
existing absolute `/usr/bin/env -i -C /`, exact three variables and pinned argv.
This selects process credentials before the harness without changing any account
or group database, adding a helper/service or claiming confinement from chroot
`/`. The harness performs no credential mutation. UID/saved-ID/GID/group/taint,
environment, kernel, packet/FD and exact output guards remain unchanged. All six
cases and five-second pair/20-second test/30-second command/BU bounds remain.
Failure is terminal with no direct-env fallback, retry or extra guest probe.

Host-only regressions cover the literal launch and refusal on credential-selection
errors or nonzero native exit, including apparently canonical stdout. Each stops
after one dispatch. These synthetic fixtures do not measure native credentials.
The [replacement build receipt](M2-native-packet-root-candidate-2026-10-15.json)
records signed source `cf558655777461b134520ce1c01b70aeb1b005cc`, two identical fresh-cache
full manifests and **7,915,026-byte** binaries, SHA-256
`22bcd131975bd7dc7bbc5e83de8356d596ffdf0a07d58b5004c37585360b0fbc`. All 80 selected inputs and generated test main
are bound; all 15,657 installed Go files match the authenticated archive before
and after each build. Only the host launcher, its host tests and this plan change
among bound inputs; compiled Go/generated inputs and artifact bytes match the
previous failed run. Actual signed Git archive/fixed-pin/artifact validation and
previous-pin refusal pass. All 11 focused host tests and 110 foundation tests,
lint, repository and secret checks pass. Required exact-head CI is linked in the PR. The changed host command/plan/source pin still requires
maintainer review and merge before another fresh same-lease native experiment,
even when the compiled Go source and reproduced binary bytes remain identical.

## Remaining acceptance

All six primitive observations remain absent. A future failure may identify a
different capture/profile/ABI boundary; do not silently relax it. Installed tool
entry, cross-process/groups 15/16/FD3/concurrent exec/parent/reap, actual PG/SQL/
source/target/observer, two-install full LC/FC/PO/BK/RS/C/M/resource and schema/
runtime/operator/public/browser/release acceptance remain open. AWS comparison
and dedicated AMD64 performance remain deferred. No product API, dependency,
workflow, live system or deployed service changes in this batch.

## Subsequent admitted experiment

Merged Core #272 was executed once under [Core #273](https://github.com/gonz0w/aervium-core/issues/273).
All entry guards passed and all six subtests ran, with four quiet passes and two
initial record-semantics failures. [The actual observation and replacement review](M2-native-packet-record-semantics.md)
retain those limits. The historical root refusal above remains unchanged; the
new record-semantics candidate has not executed.
