# Native FD candidate rebuilt with the patched compiler

Source-only build refresh under Core #302/#110. The durable provision → start →
IAM/STS use → restart business paths at `f918733407fda5f7c65f73082eddbd49e1bf4644`
are connected in source. Full installed catalog admission remains absent: the
native catalog baseline is null and compiled command activation stays false.
No ordinary-source marker or historical schema-fixture pass supplies admission.

The [existing FD builder](../../tools/fd-measurement.py) and
[measurement plan](../milestones/M2-bootstrap-control-plane/native-fd-measurement-plan-v1.md)
require Go 1.27.3 after the [admitted compiler repair](../engineering/go-1.27.3-security-review.md).
The retained candidate was built with Go 1.27.2 and older selected source bytes,
so it could not pass the current validator. A future execution permission would
not repair that mismatch. This batch refreshes the existing candidate pin; it
changes no builder, measurement, guest command, deadline, API or security policy.

Two independent existing-tool invocations built from clean signed source
`f918733407fda5f7c65f73082eddbd49e1bf4644`, with separate exclusive directories
and fresh caches outside the checkout. Both authenticated all 15,657 compiler
files against the pinned official archive before and after compilation, checked
the actual signed Git archive, used fixed offline FreeBSD/amd64 v1 / CGO-off
flags, and inventoried the same 115 selected inputs. Complete candidate metadata,
generated test-main and artifact bytes match.

The [build receipt](M2-fd-source-rebinding-2026-10-23.json) and
[current pin](../milestones/M2-bootstrap-control-plane/native-fd-measurement-candidate-v1.json)
bind the 9,352,104-byte artifact SHA-256
`bef697df9253b5ed1afebbcdb9846703b969802d5ea5a1713d1485b5b70800b6`.
Seven inspected host-only FD candidate/refusal fixtures pass. The actual
crossbuilt binary vulnerability scan reports no vulnerabilities. The fixtures
use synthetic guest responses; the FreeBSD binary was never executed or installed.
Historical source roots, compiler pins, build records and failed/unrun native
observations remain retained.

## Next execution boundary

All six corrected cases remain NOT_RUN: SELF_TABLE, STDIO_EXEC, FD3_ADOPT,
WORKER_NO_LEAK, CONCURRENT_EXEC and EXTRA_REJECT. Before execution, the exact
source/build/pin batch still needs protected publication/review/merge, and the
existing shared-host containment hold must be resolved with actual evidence.
No host reboot or retirement of the four unidentified historical Conformance
fixture groups is assumed; no new process inventory, kill or diagnostic run is
performed by this build refresh.

After those prerequisites, obtain separate action-time approval for one existing
`catalog-campaign.py measure-fd` campaign against one fresh owned FreeBSD 15.1
QEMU TCG snapshot: four vCPUs, 4096 MiB, loopback-only SSH, the existing 7200-second
outer custody ceiling and 4 GiB per-file limit. Its existing same-lease preparation
changes packages/base and reboots only that disposable guest, rotates its temporary
SSH key, then runs the fixed 25-second test with 30-second guest-command bound.
The test owns six cases with original five-second case bounds, anonymous IPC and
owned child/pipe joins. It starts no PostgreSQL cluster or product listener and
uses no product credentials. Exact cached image/package/interpreter/source hashes,
OS-assigned loopback-only SSH port policy and private attempt paths must be bound in the eventual reviewed
execution packet; this document authorizes none of those effects.

Positive evidence requires all named cases and independently confirmed VM/SSH/key/
process/pipe cleanup. Failure or uncertainty retains original private evidence and
custody, never resumes/replays the attempt or deletes uncertain resources. Even a
passing FD campaign would establish only these descriptor/exec primitives. Full
installed catalog, peer/identity/key/file/database/crypto/runtime qualification and
the real durable Console workflow remain subsequent gates; activation stays false.

Backup/restore/rotation formats remain a separate design admission under #116.
Their exact authenticated encoding and native tool privilege boundary are not
admitted by this candidate refresh or by the connected provision/restart source.
