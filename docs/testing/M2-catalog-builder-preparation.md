# M2 disposable catalog builder preparation

Tracked under [Core #76](https://github.com/gonz0w/aervium-core/issues/76),
supporting [#110](https://github.com/gonz0w/aervium-core/issues/110) and
[#105](https://github.com/gonz0w/aervium-core/issues/105).
Authority: admitted [BU01–BU10](../engineering/native-builder-upkeep-v1.md) and
[BU-T01–BU-T14](../engineering/native-builder-upkeep-test-design-v1.md), maintainer
merge [Core #244](https://github.com/gonz0w/aervium-core/pull/244).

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
