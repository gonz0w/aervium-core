# M2 disposable catalog builder preparation

Tracked under [Core #76](https://github.com/gonz0w/aervium-core/issues/76),
supporting [#110](https://github.com/gonz0w/aervium-core/issues/110) and
[#105](https://github.com/gonz0w/aervium-core/issues/105).
Authority: admitted [BU01–BU10](../engineering/native-builder-upkeep-v1.md) and
[BU-T01–BU-T14](../engineering/native-builder-upkeep-test-design-v1.md), maintainer
merge [Core #244](https://github.com/gonz0w/aervium-core/pull/244).

Status: **PASS for one bounded standalone preparation** at signed/DCO source
`6163c89e9a34214b7025e8b4a846e352e85d28c0`, local date 2026-10-13.
The [structured receipt](M2-catalog-builder-preparation-2026-10-13.json) retains
exact UTC fetch times, source/input/command hashes and failed candidates.
This is not full BU-T native fault, two-install catalog, helper/ABI or runtime acceptance.

## Selected native observations

| Observation | Result and boundary |
| --- | --- |
| Before graph / unused tooling | 518 packages; exact forward/reverse graph and pkg dry-run agree on 18 unused ports. Before/after removal preserves every protected package and yields 500 packages. No guest Python is invoked. |
| Fresh before audit | Three findings in two inherited packages, retained with fresh VuXML bytes/hash/status. No runtime-only filtering or suppression. |
| Authenticated preparation | Exact HTTPS/fingerprint pkgbase profile; patched and rebooted kernel/running-kernel/userland all 15.1-RELEASE-p4, ABI FreeBSD:15:amd64. |
| Runtime admission | Four exact previously admitted archives; final 504-package graph, all options/dependencies and installed-file checks pass. Six PostgreSQL executable hashes match. No database/helper starts. |
| Actual libraries | Nineteen filesystem libraries have canonical target ownership and hashes; port libraries match admitted bytes. Six kernel-backed vDSO mappings are classified separately, not treated as package files or ABI qualification. |
| Fresh final audit | Zero findings in the whole installed package graph. Compressed transport retains the 8 MiB wire cap; the 10143189-byte VuXML artifact streams to its exact digest within the separate artifact limit. This is dated package metadata evidence, not a complete base/source/native safety proof. |
| Wrong-archive entry | Same signed source refuses an independent wrong client archive before VM boot/package mutation, with confirmed host joins. |
| Final teardown | Owned handles/Wait, command I/O and timer join; rotated private keys/configs removed; compressed/expanded baseline assets and bound sources unchanged. Standalone receipt has no live-guest, catalog helper or product authority. |

QEMU TCG on macOS ARM64 uses four CPUs/4096 MiB. Private receipts retain exact
argv, PIDs, source, QEMU executable/version, package/repository and command logs;
the Git receipt publishes only reviewed fixed fields, hashes, counts and system
library/package identities. No physical AMD64 performance claim is made.

## Retained failed and nonqualifying attempts

| Attempt | Failure / preserved limitation |
| --- | --- |
| 1 | Native pkg query emits empty dependency placeholders; reject before mutation. Parser now requires complete, unique placeholders/edges. |
| 2 | Native audit summary differs from the initial fixture; source edits during execution independently invalidate qualification. Its old baseline field combined source and image checks; preserve original fields, never turn it into passing evidence. |
| 3 | Raw VuXML exceeded the 8 MiB response cap. Forced local I/O closure retains uncertainty and private recovery files; no passing join or preparation claim. |
| 4 | Native pkg deinstallation header differs from the initial fixture. Exact set/count reconciliation now accepts that observed format and rejects conflicts; no package mutation in this failed attempt. |
| 5 | Native pkg info returns a one-element JSON array. Both admitted single-object shapes are now bounded; batches/duplicates/hostile structures reject. Its disposable package/base work is not a passing preparation. |
| 6 | Actual ldd includes vDSO rows. The filesystem set matches admission but this attempt is not a complete passing library/audit result. |
| 7 | Tool removal leaves optional libexec absent. Actual shell regression covers absence, residue and symlink refusal; this attempt verifies libraries but does not run the final audit. |

Every attempt retains its own signed source and private log/receipt hashes. The
passing attempt is fresh and its teardown is verified. Attempt 3 retains its
recorded I/O uncertainty and recovery files; no passing join is inferred. The initial failed portable
fixture is retained too: it attempted to replace text absent from the reverse
rows, so its negative expectation was invalid. Corrected fixtures and all **31
focused tests / 99 foundation tests** pass. Required PR CI is linked on the exact
final review head; documentation-only evidence overlay changes no implementation
or native inputs. Existing conservative selection and broader gates are unchanged.

## Explicit local command

Run from a clean signed/DCO candidate using the reviewed macOS ARM64 Python 3.14.7
venv in isolated mode. Inputs must already exist and match the reviewed hashes;
the command performs no image download or new package-source build. Provide the
owner-controlled SSH allowed-signers authority already used for commit verification.
The output directory must be fresh; older passing/failed evidence is never overwritten.

```sh
.tools/venv/bin/python3 -I tools/catalog-builder.py prepare \
  --images /path/to/reviewed/local-bsd/freebsd \
  --packages /path/to/admitted/runtime-archives \
  --allowed-signers /path/to/owner/allowed-signers \
  --private-output /path/to/new/private-attempt
```

Supply the canonical filenames for the four admitted archives: ICU 76.1,1,
libedit 3.1.20260512,1 and PostgreSQL client/server 18.6. The dependency admission
receipt supplies exact hashes, sizes, options and graph; renaming an authenticated
cache archive does not change its bytes or provenance. Changed packages, versions,
options, source, site hooks or interpreter artifacts cause refusal.

The command creates one checksum-verified, readonly-baseline QEMU TCG snapshot,
four CPUs/4096 MiB, loopback-only SSH, no shares/VNC/agent/cloud credentials.
It rotates the public builder bootstrap key before inventory/mutation. Commands
have fixed or strictly validated argv, independent 7200-second overall custody,
shorter stage limits and capped stdout/stderr. Pipe EOF and actual child Wait are
separate obligations. An interrupted Start or unconfirmed pipe join retains custody
and private files; a forced local close is not treated as completed input/output.

The outer campaign observes its original child with non-consuming `WNOWAIT`.
`ECHILD`/`ChildProcessError` permanently revokes that reservation: no later group
signal or consuming wait is permitted, even if the `Popen` object reports a status.
Before the sole actual wait, signal authority closes irrevocably. A failed or
partially completed wait retains the original object and explicit cleanup debt;
it cannot enter another kill/wait fallback. Ordinary metadata observer failures
still receive independent final stop/proof/join attempts while the reservation
is held. Failed receipts preserve the first failure and separate cleanup errors,
with the same original deadlines and no native work retry.

Complete package and both-direction dependency inventories precede removal.
The computed unused-port set must match pkg's dry-run, exact versions and counts;
base/pkg/runtime are protected. The inventory is rechecked immediately before
mutation. Authenticate pkgbase updates and reboot; install only exact admitted
archives. Reconcile final graph/manifests/file integrity and fresh whole-package
audit. No guest Python, product key, database cluster, role fixture or Go helper
is launched. The generic full native product/hosted paths remain separate.

VuXML is retained as a compressed artifact under the same 8 MiB wire-response
cap; its expanded bytes are hashed in 64 KiB streaming chunks, with an independent
64 MiB artifact ceiling and exact size/digest checks. This does not parse XML on
the host or enlarge diagnostic/inventory response budgets. Preserve both failed
raw-transfer and artifact-mismatch observations. pkg's native parser remains an
external-tool boundary, bounded by the owned guest resources and stage deadline.

Base preparation requires the exact HTTPS pkgbase repository and fingerprint
profile. After install, all six admitted PostgreSQL executable hashes, declared
options/dependencies, actual dynamic library set, resolved canonical-file ownership
and port-library digests are checked. Changed base library bytes remain dated
authenticated preparation evidence; they do not admit installed catalog helpers,
their ABI or future runtime interoperability. Service-script handling is disabled
for archive installation; this command starts no database or product listener.

## Portable verification and native limits

Independent fixtures cover malformed/truncated/oversized/duplicate identities,
forward/reverse conflicts, protected Expat dependencies, runtime version/options
boundaries, expanded/unknown removal sets and unplanned before/after changes.
Actual host subprocesses cover large duplex stdin/stdout, private stderr, exact/
one-over output, failed Start/exit, local timeout, independent overall watchdog,
pending late Start and an independently owned writer holding a pipe after parent
Wait. Restored input/late return cannot revive a terminal attempt. Private canaries
remain absent from structured command summaries.

Fake-only campaign regressions cover lost reservations, stale returned status,
loss immediately before a positive call, partial terminal waits, and transient
versus unresolved observer failures. These tests create no native guest and
make no real group signal. Changed controller/test bytes invalidate the historical
FD candidate inventory; its ancestry and signed exact-source gate remain enforced.
A fresh reviewed source inventory, source ancestry binding and offline artifact
are required before a new execution packet can be considered. Prior packets,
native failures and all six unrun corrected FD cases remain unchanged.

These observations implement selected portable portions of BU-T01–BU-T14.
They do not pass their full native package/kernel/SSH/reboot/library/fault matrices.
Native attempt receipts are candidate-specific and remain separate from historical
Python/Expat findings, hosted verification ordering, full guest Python/CLI/vendor
provenance, and FC/PO/BK/RS/C/M/catalog/startup/runtime/release acceptance.
AWS comparison and dedicated AMD64 measured performance stay deferred.

## Receipts and recovery

Raw command output and the private `receipt.json` stay in the owner-only attempt
directory. Only hashes, fixed phase/result fields, exact admitted versions and
reviewed named observations may be carried into Git. No automatic public report,
workflow dispatch or status synchronization is added. After a successful standalone
preparation, the VM is stopped, child/timer joins confirmed, rotated credentials
removed and all baseline assets/source bindings reverified. That stopped receipt
does not grant a live guest, installed binary or product startup authority.

On unknown joins retain the private directory and strong custody for recovery;
do not discard keys/snapshots or publish success. Recover the owned process/pipe
obligations independently and start a fresh attempt rather than resume a partial
package transaction. GitHub retains live issue/Project status and dependencies.

## Fresh FD source binding, October 19

The [build receipt](M2-fd-source-rebinding-2026-10-19.json) records two independent
exclusive offline builds from signed qualification source
`1e9668d344b3ea51e52fd8f14a02edc018569ee4`, descending from the campaign reservation
correction. Complete candidate metadata, source inventory, generated test main,
authenticated compiler and artifact bytes match. The successor pin binds that
exact source; current-source, signature, ancestry and archive checks remain intact.
The artifact hash matches the historical binary because Go inputs did not change;
this does not admit the old controller/source binding or refresh any native result.

All six corrected FD cases remain NOT_RUN. Historical pins, failed receipts and
old execution proposals stay frozen in their original sources. A new exact packet,
independent review and human approval are required before any native attempt.
