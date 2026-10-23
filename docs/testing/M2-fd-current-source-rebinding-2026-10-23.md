# FD candidate bound to the connected durable source

Source-only continuation of [Core #302](https://github.com/gonz0w/aervium-core/issues/302)
under [#110](https://github.com/gonz0w/aervium-core/issues/110). The same-lease host
collection checkpoint is signed `ecaa2491116e2f7011e92f2d2ab5340724d98e15`.
Twenty-four of the earlier candidate's 115 pinned source files have changed as
that connected product path was implemented. The unchanged validator correctly
refuses that old candidate against the current source. A new execution approval
alone would not correct this source mismatch.

The existing offline FD builder was run twice from that clean signed checkpoint,
using separate exclusive directories/caches and the already authenticated Go
1.27.3 archive. Both builds authenticate all compiler files before/after use,
bind the actual signed Git archive and select the same 210 source inputs. Complete
candidate metadata, generated test-main and artifact bytes agree. The
[successor receipt](M2-fd-current-source-rebinding-2026-10-23.json) and
[current pin](../milestones/M2-bootstrap-control-plane/native-fd-measurement-candidate-v1.json)
bind the 10,154,782-byte FreeBSD/amd64 binary SHA-256
`8fc417d36e619c5ac30e9e3eaa4805a38a8e31ae53839007ee2c90d679350a34`.
The independently generated build metadata SHA-256 is
`18072471309eb1cacc21db8f4f65ada44ffcb9e8caacb004e76a74a46f9a7914`.
The pin displays every source hash on its own indented line; its parsed JSON
object equals both independent build records exactly. The receipt distinguishes
the pin's serialized digest from the original build metadata digest. Initial
unchanged secret scans flagged two public source hashes next to authentication
filenames; those failures remain retained. No value, schema, validator, scanner
policy or allowlist changes.

Seven existing inspected host-only refusal/staging fixtures pass. The actual
crossbuilt binary vulnerability scan reports no vulnerabilities; its initial
sandbox DNS failure is retained separately. No generated FreeBSD binary, native
child, guest, SSH connection, PostgreSQL cluster or credential operation ran.
No builder, measurement case, guest invocation, deadline or security guarantee
changes. Earlier dated build receipts, artifacts and source pins remain retained.

## Remaining execution boundary

The shared read-only observation at 2026-10-23 12:25:01 UTC establishes a later
host boot at 12:05:50 UTC and changed session. It establishes present retirement
of pre-boot host processes only. This source refresh reuses that receipt without
another boot/process query. Historical cleanup remains UNKNOWN; failed evidence,
retained artifacts and separate native, credential, security and activation holds
remain unchanged. It does not qualify a guest, storage or new process group.

First publish/review/merge the exact candidate/build/pin through required checks
when the separate publication/CI hold is explicitly reassessed. Then obtain fresh
action-time approval for one existing `catalog-campaign.py measure-fd` campaign,
with exact cached image/package/interpreter/source/tool/binary hashes and private
attempt paths in its reviewed packet. No unused Aervium native campaign authority
is established here. The C0 demonstration is consumed; source-design approvals
and the reboot do not authorize an execution or revive a trial.

The existing measurement plan retains one fresh FreeBSD 15.1 QEMU TCG snapshot,
four vCPUs, 4096 MiB, loopback-only SSH, a 7200-second outer custody ceiling and
4 GiB per-file cap. Same-lease preparation changes/reboots only that disposable
guest and rotates its temporary SSH key. The fixed measurement has a 25-second
test timeout, 30-second command bound and original five-second case bounds. It
starts no PostgreSQL cluster or product listener and uses no product credentials.
Positive completion requires original VM/SSH/key/process/pipe joins; failure or
uncertainty retains private evidence/custody without automatic retry or disposal.

All six cases remain NOT_RUN: SELF_TABLE, STDIO_EXEC, FD3_ADOPT, WORKER_NO_LEAK,
CONCURRENT_EXEC and EXTRA_REJECT. Even a passing future FD run establishes only
those primitives. Full entry/FD/SSH/loader admission, native catalog equality across
two installs, resource/cleanup qualification and the actual explicit install →
provision → start → public identity use → restart → Console workflow remain open.
Compiled primitive expectations stay empty, the catalog baseline stays null and
durable activation stays false.
