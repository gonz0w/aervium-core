# Disposable M2 catalog builder upkeep v1

Status: **Admitted for bounded local catalog preparation** through maintainer
merge of [Core #244](https://github.com/gonz0w/aervium-core/pull/244), canonical
signed/DCO `bc9a62bfaacc438050edfbad96b8d1d8029852ab`. Native evidence and
installed catalog executable/ABI admission remain separate.
Review under [Core #76](https://github.com/gonz0w/aervium-core/issues/76), supporting
[schema gate #110](https://github.com/gonz0w/aervium-core/issues/110) and
[first-slice gate #105](https://github.com/gonz0w/aervium-core/issues/105).
The [source review](../testing/native-builder-source-review-2026-10-13.md) and
[planned Test Design](native-builder-upkeep-test-design-v1.md) belong to this batch.
GitHub owns live status; this document defines the admitted execution boundary.

## Original-budget controller correction, October 19

Invoke `tools/catalog-campaign.py`, forwarding the existing builder arguments.
Direct builder CLI entry rejects without its outer context. One monotonic origin
allocates 6900 seconds to work, 270 to worker cleanup and 30 to outer proof and
receipt publication, within 7200 seconds. Every worker command/cleanup wait is
shortened by those absolute deadlines; synchronous image/source hashing and the
worker's receipt are inside the independently supervised worker lifetime.

All local commands share the outer worker's session. The outer owner retains
that directly created root unreaped while cancelling and proving the whole
group contains only the terminal root, then performs its sole wait. No group
signal/probe occurs after reap. Missing proof, inherited pipe debt, surviving
descendants or incomplete receipt fails and prevents retry. Transient observer
failures still attempt owned cleanup/proof/reap within the original budget.
An unresolved failure records debt; a module-level handle does not survive CLI
termination or grant later PID-based signal authority. Only this campaign's
session is signal authority; guest-output identifiers and unrelated tasks are not.

The worker and QEMU inherit a 4-GiB hard per-file RLIMIT_FSIZE. This also covers
an anonymous COW file; the shared baseline is read only. The outer owner observes
a 6-GiB/512-entry private namespace ceiling and stops work on excess or aliases.
This observed aggregate limit is not an OS filesystem quota, and it cannot count
unlinked open files. It complements the inherited per-file bound; no claim of
hard aggregate containment is made. Kernel/filesystem stalls or host loss can
leave failed custody; they never produce success. No native qualification or
new execution authority follows from this source correction.

## Purpose and requirement mapping

The inherited FreeBSD builder has dated Python 3.12.14 and Expat 2.8.4 findings.
The October 10 dependency lab's removal/upkeep and October 12 SQL fixture's
later findings have different disposable candidates. Neither result establishes
today's builder inventory. The merged host Python disposition does not admit
guest tooling. This proposal gives the next catalog fixture a reproducible,
minimal guest preparation path without requiring a vulnerable guest interpreter.

This is qualification tooling, not M2 product provisioning or removal. It
supports PRD-M2-ID-011/012, TDD M2-OPS-001/002, M2-COMPAT-001 and M2-BUDGET-001
in the [approved M2 package](../milestones/M2-bootstrap-control-plane/README.md).
It preserves the accepted [native dependency admission](../milestones/M2-bootstrap-control-plane/dependency-native-admission-2026-10-10.md)
and [FC/PO/BK fixture contracts](../milestones/M2-bootstrap-control-plane/catalog-role-fixture-control-v1.md).
It does not satisfy their full native cases, grant startup authority, change
schema/query hashes or admit an installed controller/Owner/observer executable.

## Selected profile and explicit exclusions

Select **local QEMU TCG, disposable FreeBSD/amd64 15.1 catalog qualification**.
Use the existing pinned builder 2.2.8 compressed image and expanded image digests
in [local-bsd-images.json](../../tools/local-bsd-images.json). The reviewed
source controller runs on the named host Python 3.14.7 boundary. Guest inspection
and upkeep use base shell and the inventoried package manager; later catalog
qualification uses separately admitted installed Go helpers and PostgreSQL tools.
No guest Python, pip, Git, compiler, XML build tool or source rebuild is needed
for this profile. It consumes the previously admitted exact package archives.

Keep these boundaries separate:

| Boundary | Admission in this proposal |
| --- | --- |
| Local catalog preparation | Admitted contract/Test Design; implementation and candidate evidence remain distinct |
| Full native product suite | Still needs its guest interpreter/import/artifact disposition; `bsd-native-prepare.sh` installs Python/Git and is not this profile |
| Hosted vmactions/anyvm | Source inspected only; helper digest is currently checked after initial execution; no hosted launch admission |
| OpenBSD/native client/CLI | Existing dated evidence only; no new inventory, artifact or execution |
| Installed catalog binaries/ABI | Separate exact source/binary/FD/SCM_CREDS2/resource review before launch |
| M1 release, AWS and measured AMD64 performance | Existing open/deferred gates; no change |

Do not invoke the general `local-bsd.py run`/native product preparation path as
an upkeep shortcut. A later implementation must expose a distinct, explicit
catalog preparation path with no fallthrough to product tests. No Actions
workflow, package pin, baseline image or persistent host/service change is
proposed. The shared inherited image remains an immutable input, never an output.

## Preparation and publication obligations

**BU01 — source and image custody.** Bind the signed/DCO candidate tree, controller
source, host interpreter/startup/package receipt and selected input archives.
Before boot, reject symlink/substituted baseline/archive inputs and mismatched
compressed/expanded hashes. Use a fresh owner-only temporary directory and
copy-on-write snapshot; no host filesystem sharing, writable baseline, remote
VNC/tunnel, inherited SSH agent, cloud credentials or public port forwarding.
Use the existing local loopback-only SSH transport and reviewed resource profile;
record actual QEMU executable/version/hash and launch arguments. An image digest
proves input identity, not absence of vulnerabilities in that image.

**BU02 — bootstrap and live-system isolation.** The published builder bootstrap
key is disposable transport material, never a product secret. Rotate guest
authentication to a fresh private key before inspection/mutation, verify the
rotation, discard the bootstrap copy and bind the private host-key record to
this one owned VM. Clear AWS/GitHub/PG/SSH-agent and owner-overridden loader inputs
from the child environment. No forwarded agent, host socket, customer data or
product wrapping/signing/TLS key enters the guest. Inspection failure is terminal;
no best-effort continuation into package work or catalog helpers.

**BU03 — complete before inventory.** Collect kernel/running-kernel/userland,
ABI, pkg version/executable hash, repository configuration/fingerprint/catalog
hashes, every installed package's exact name/version/origin/automatic flag,
forward/reverse dependencies and installed-file integrity. Separate base packages,
ports, package manager and unowned files. Record the fresh full installed-package
audit, exit status, raw report hash, VuXML bytes/hash and fetch time even when it
reports findings. No filtering to the four runtime packages, fixed-version
assumption or reinterpretation of audit failure as success. Bound output and
reject truncated/duplicate/ambiguous inventory rather than silently omit entries.
The host collector caps each inventory/audit response at 8 MiB, the graph at
4096 packages and 32768 dependency edges, and a package identity field at 256
ASCII bytes. Reject invalid separators/control characters, unknown field shapes,
and one-over counts before publishing a graph. Invoke commands using fixed argv
or reviewed shell scripts; never evaluate package/report text as commands. Raw
private diagnostic streams also have a cap; reaching it fails collection rather
than treating the retained prefix as a complete report.
The implemented transport keeps the same 8 MiB response cap for compressed VuXML
artifacts. Expand only in 64 KiB hashing chunks, with a separate 64 MiB artifact
ceiling and exact observed size/digest binding. Artifact collection does not parse
XML on the host or relax inventory/diagnostic limits; native pkg parsing remains
an external execution boundary under the guest resource/deadline profile.

**BU04 — reviewed package closure.** Protect all FreeBSD base packages, pkg and
the admitted PostgreSQL client/server, ICU and libedit runtime closure. Their
versions/options/archive hashes remain those in the accepted dependency receipt;
the server's ICU requirement is independent of client `pg_config`. Verify staged
archives before package scripts/installations and retain notices/provenance.
Check actual shared-library ownership/dependencies after install. Existing mismatched
PostgreSQL/runtime packages must be rejected, not silently accepted or rebuilt.
If the retained graph requires an additional port, changed archive/options or
unreviewed base update, stop for its separate admission. Installed pkg and base
are qualification dependencies, not new product runtime dependencies.

**BU05 — bounded removal plan.** Use the complete reverse-dependency graph and
package manager's dry-run to remove unused inherited tooling, including Python
and any now-unused Expat chain, in this disposable snapshot. Reconcile the exact
planned removal set against the observed graph before mutation: no protected
package, new installation, implicit upgrade, unrecognized dependent or missing
dependency is permitted. Retain the plan and its input/output hashes. The
[pkg-delete manual](https://man.freebsd.org/cgi/man.cgi?query=pkg-delete&sektion=8)
documents that dependency removal can expand the set; a requested package name
alone is not the complete plan. Do not use force, blanket autoremove, signature
override or direct file deletion to hide package findings. If Expat remains
required, or removal would damage protected transport/runtime, stop and review
its exact replacement artifact/closure separately. No blind version upgrade.

**BU06 — authenticated base preparation.** If base patches are needed, use the
previously reviewed pkgbase/fingerprint or freebsd-update method, record the exact
download/install transaction and archive hashes, and reboot the owned disposable
VM. Never install Python/Git through the general preparation script. Verify boot
identity changed and the recorded kernel/running-kernel/userland/ABI agree after
reboot. Interrupted, unauthenticated, unknown or incompatible base preparation
is terminal; it cannot qualify the inherited image or another snapshot.

**BU07 — final inventory and dated audit.** Independently recollect the full graph
and reconcile every before/after addition/removal/version change against the
admitted plan and base transaction. Verify dependency consistency and retained
installed-file integrity; capture exact pkg command/options/status. No guest
Python/pip, leftover interpreter symlink/unowned executable or unexpected Python
extension is allowed in this profile. Do not launch inherited Python to discover
its version or parse package output; use shell/pkg and the host parser. Repeat
the full audit with a freshly fetched, hashed VuXML database. A findings result,
fetch error, unavailable database, missing report or parser disagreement fails
preparation. A zero-finding package audit is dated package metadata evidence,
not proof of all base/unowned/native code safety. Keep the original failed audit.

**BU08 — handoff is explicit and bounded.** Produce only a private preparation
receipt tied to the candidate, owned live VM and exact final inventory. It is
not a reusable public baseline, executable admission or passing catalog result.
The same supervisor retains snapshot/key/process/transport custody; no helper or
database starts until its own installed binary/source/ABI/profile and preparation
receipt are verified. Changing packages, source, image, interpreter, host startup,
transport, ABI or helper binaries invalidates handoff and requires new evidence.
Two fresh catalog installations each need their own preparation/teardown receipts.
The historical schema source inventory's null baseline remains null.

**BU09 — teardown and recovery.** Start the overall deadline before VM launch.
Preparation has an explicit 7200-second ceiling, with shorter stage deadlines
and bounded child output; expiry triggers teardown independently of a blocked
guest operation. This is a preparation budget, not the FC fixture's 30-second
wall/five-second peer limits; those remain separate after an admitted handoff.
Every timeout/failed inspection/partial package transaction/failed reboot/helper
entry refusal causes terminal failure and independently owned teardown. Wait/join
the exact owned QEMU child and host SSH/subprocess/pipes; remove rotated private
keys and temporary snapshot material only after confirmed joins. Do not signal
parsed foreign PIDs, wait on finalizers or treat a killed guest as proof that host
callbacks/FDs are joined. Unknown teardown retains private custody for recovery
and prevents a success receipt. Confirm no owned listener/process/socket/key
remains and baseline compressed/expanded hashes are unchanged after teardown.
Recovery discards the failed snapshot and starts a fresh attempt from pinned
inputs; no resumed partial transaction or late successful callback revives it.

**BU10 — review and evidence boundary.** Publish sanitized hashes, exact versions,
named results and failed/skipped attempt references only after complete teardown.
Retain raw package inventories, logs, signed-source/archive checks and native
process details privately. No private key, process credential, path-bearing
operator response or product secret enters public reports. Tooling test cases
below remain planned until actual execution and candidate-specific receipts.
Required foundation checks do not satisfy native preparation or FC/PO/BK cases.

## Delivery and tracking

The explicit [preparation command](../../tools/catalog-builder.py) implements this
qualification path without falling through to product/native/anyvm tests. Its
[usage and evidence scope](../testing/M2-catalog-builder-preparation.md) separate
portable process/plan tests from native outcomes. The standalone command always
tears down the guest and exposes no reusable live-VM handoff or helper launch token.
Any future composed handoff still needs its own exact installed binary/ABI/profile
review and the same owned supervisor; a stopped preparation receipt cannot admit
another guest or installation.

Maintainer review of this combined source/upkeep/Test Design proposal precedes a
coherent implementation batch: explicit local preparation controller, bounded
inventory/plan comparison, malformed/failure tests, native preparation receipt
and independent teardown, within the admitted scope. Existing helpers and runtime
queries remain frozen unless their own reviewed contract changes. No automatic
workflow dispatch or live service is added. Native catalog launch still waits
for the separately reviewed new binary/ABI/resource profile.

Use Refs for #76/#110/#105. Close #76 only after every host/CI/delegated criterion
has matching reviewed evidence; catalog-only guest preparation cannot close
full native product/CLI/hosted/vendor provenance boundaries. Existing child
inventory closures do not remove those boundaries. Keep issue/Project status,
priority, phase and native dependencies synchronized manually.

## Separately reviewed primitive measurement mode

The bounded [packet measurement plan](../milestones/M2-bootstrap-control-plane/native-packet-measurement-plan-v1.md)
adds an explicit `measure-packet` mode under Core #261. It requires separately
reviewed exact signed source/build/binary/plan, current whole-package audit and
the same actual BU lease through final VM/key/transport teardown. It executes only
the pinned single-process root socket/FD harness; no catalog helper/database or
installed entry is admitted. Standalone `prepare` remains non-executing and tears
down as before. No stopped receipt/live-handoff, generic test dispatch or new
service/workflow is authorized. Local observations cannot close full BU/native gates.
