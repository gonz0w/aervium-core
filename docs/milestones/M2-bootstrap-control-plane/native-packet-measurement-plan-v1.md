# M2 native packet primitive measurement plan — v1

Status: proposed measurement cleanup-scope replacement review under Core #279, parent #110.
Requirements M2-STATE-002, M2-UPGRADE-002, M2-OPS-002, M2-BUDGET-001.
Authority: admitted [LC implementation/native admission stages](catalog-installed-fixture-custody-v1.md),
[packet source profile](catalog-native-packet-profile-v1.md), FC02/03/05/07/11/13/14
subsets and [BU upkeep](../../engineering/native-builder-upkeep-v1.md).
Maintainer merge of this **exact source/build/binary/plan PR** admits only the
bounded measurement below, after current builder/audit checks. No experiment
runs while preparing this PR. A pin/template/signature alone cannot infer human
review or authorize broader installed/native catalog work.

## Candidate and independent authorities

The fixed [candidate pin](native-packet-measurement-candidate-v1.json) binds the
signed implementation source, complete selected local Go/test/embed input set,
all host stage/plan sources, compiler archive/tree, generated test main, build flags,
exact binary length/hash and exact invocation/output. The source commit precedes
the pin/evidence documentation overlay; no binary embeds its own or a sibling's
hash. The whole source commit and final review head retain SSH signatures/DCO.
The host validates clean signed HEAD, source ancestry, actual Git archive bytes,
current source hashes and the fixed Git-owned pin before VM boot. There is no
caller expected-hash/plan/command override. All compiled local imports are the
product module/standard library; no external runtime module or CGO.

The retained Go 1.27.3 candidate is historical. For a new candidate, follow the
[patch review](../../engineering/go-1.27.5-security-review.md). Build offline with the
cached, SHA-256-authenticated Darwin/arm64 archive for that patch. Compare every installed Go archive file (including assembler headers) and
its exact inventory to that archive before/after build; record a compact full-tree
digest plus compiler identity. Use a fresh cache, fixed FreeBSD/amd64 target,
CGO disabled, trimpath/buildvcs false and empty linker build ID. The candidate
builder performs **no VM/guest execution**. Building again must reproduce the
binary before execution admission; failed or different builds remain evidence.

## Exact entry and scope

Execute only `TestNativePacketMeasurement` from the pinned FreeBSD/amd64 test
binary, with exact arguments `-test.run=^TestNativePacketMeasurement$`,
`-test.timeout=20s`, `--`, `aervium-native-packet-measurement-v1`. Normal native
`go test` skips the experiment; broad/altered/extra argv cannot opt in. The literal
base launcher is `/usr/sbin/chroot -u 0 -g 0 -G 0 /`, followed by
`/usr/bin/env -i -C /` and only PATH=/usr/bin:/bin, LANG=C, LC_ALL=C before Go
startup. It explicitly selects process UID/GID/supplementary group 0; it does not
edit accounts/groups, install a service or claim filesystem confinement from
chroot `/`. The unchanged kernel guard must still observe all real/effective/
saved IDs 0, untainted state and exactly group 0. Do not inherit SSH login groups
or add a fallback if selection/entry fails. Admit these exact three entries once
each in any enumeration order: libc may rebuild their ordering. Reject every extra, duplicate, missing or
changed entry without echoing its contents; root IDs and environment have separate
redacted refusal messages. Test entry requires real/effective root, complete untainted
kernel root credentials and exact 15.1-RELEASE-p5. A different patch/profile fails;
change scope/candidate through a reviewed PR rather than weakening the check.

One test process only. Anonymous AF_UNIX sockets, Go-created poll descriptors and
three pipe canaries; no child/exec or credential mutation inside the harness,
database connection, catalog helper, network listener, account/group database
mutation, installed service or product key.
The fixed pre-harness base launcher alone selects process credentials, then execs
the existing base env and exact binary; all remain under the original host bound.
Original per-pair <=5-second contexts bound acquisition, I/O, cancellation and
local cleanup; independent test-process 20-second and host command 30-second bounds
are failure backstops. Trials are independent primitive experiments, not renewed
worker/fixture budgets or extra database attempts. Maximum two simultaneous pairs;
1025 payload/512 ancillary scratch, eight 1024-byte records each direction,
1026-byte short-read/tail probe, 1025-byte endpoint rejection, one-byte missing-EOR
probe and exactly three SCM_RIGHTS canaries. No flood loop or endpoint reassembly.

| Case | Observable passing primitive; mismatch is failure |
| --- | --- |
| ABI | Both actual original sockets are CLOEXEC/nonblocking with persistent credentials read back. Three actual records each direction, EOR and independent native cmsg layout/padding/root-PID/one-group oracle. Production native I/O must preserve/normalize only its reviewed requested CLOEXEC flag. |
| LIMITS | Eight actual 1024-byte records each direction pass; ninth send is terminal. This measures selected packet/count/8192-byte inequality, not every canonical-message or allocation/resource gate. |
| TRUNCATION | Raw 1026-byte send: first receive yields 1025 bytes, credentials and normalized flags 0; second yields the retained final byte, no control and EOR. No atomic-discard/MSG_TRUNC assumption. Endpoint rejects a complete 1025-byte record and a one-byte send without EOR, remains failed on another receive, and never reassembles. |
| EMPTY_EOF | Raw zero-byte send yields credentials with zero payload/normalized flags; independent raw oracle validates the control. After write-half shutdown, raw receive yields zero payload/control/normalized flags. Endpoint rejects the control-only message as an error distinct from EOF and remains failed. A mismatch rejects; no empty/EOF fallback. |
| RIGHTS | Three actual received pipe descriptors are kernel-CLOEXEC **before** the explicit marker, then marked/closed once and immediately observed EBADF; payload always rejects. This is not truncation/flood/concurrent-exec leak qualification. |
| CANCEL | Actual native receive method enters, original context cancels, actual receive returns, and close/watch/known descriptor obligations join. A barrier does not prove a particular sleeping kernel instruction. |

Changed raw-probe mismatches report only payload/control byte counts, normalized
flags and error presence. No bytes, FD/PID, credential fields or error strings are
printed. These exact tuples are source-derived replacement hypotheses until the
new candidate is reviewed and measured; the prior failed guards emitted no tuple.

Actual expected sender identity comes from current kernel capture, independently
of ancillary byte decoding. The raw cmsg oracle uses syscall's native parser and
fixed root one-group words rather than the production ancillary decoder. No payload
assertion supplies authority. Known originals/duplicates and received canaries
have immediate EBADF closure probes; descriptor reuse or uncertain close fails. Each pair
cleanup requires all its known originals/duplicates absent and that exact pair
absent from the retained registry. A case-level cleanup is registered before
acquisition, so it runs after every pair cleanup (including Fatal paths) and
requires the complete registry empty. Another live pair awaiting its LIFO cleanup
is not attributed to the pair already closed; the final global gate is retained.
This does not claim global FD-inventory/history, arbitrary hidden descendants or
concurrent-exec leak freedom. Uncertainty remains rooted for outer teardown.

## Same-lease host stage and terminal predicate

New explicit `catalog-builder.py measure-packet` reuses the concrete BU custody
from before QEMU acquisition through teardown. Standalone `prepare` still performs
no experiment and always tears down. Inputs are the existing reviewed readonly
baseline/archive set and private allowed-signers authority, plus the artifact
whose expected bytes come only from the committed pin. No download/build/install
or new guest Go/Python interpreter is added at execution.

On one fresh owned QEMU TCG snapshot, perform the full existing package/removal/
authenticated patch/reboot/runtime/library/current-audit preparation first. A
stopped prior preparation receipt cannot transfer its VM lease. Only then upload
the exact binary into the root-only existing preparation namespace with noclobber,
no symlink/overwrite/retry, chmod 0555 and hash readback. Execute the fixed literal
entry once. Require its exact six-case canonical summary plus testing `PASS` and
zero exit/empty stderr; PASS-only/skipped/extra/partial/error output fails.

The host source/binary/pin/HEAD must remain unchanged through final checks. Retain
actual QEMU/SSH handles, command stdin/stdout/stderr/Wait and original BU deadline.
Only after actual VM/transport/key/reader/writer/timer joins, unchanged immutable
baseline and all source checks may overall `passed` become true. An inner
`local_measurement_pass` in failed **private** evidence does not publish success.
Timeout, nonzero exit, unsupported kernel, audit finding, unknown rights/FD/EOF or
changed input retains failure/private recovery files and suppresses publication.
No forced close/death/elapsed time substitutes for callbacks; no partial resume.
The existing package/advisory disposition under #76 remains independently open.

## Not admitted by these observations

No ordinary non-root/saved-ID/taint/group-15/16 behavior, cross-process credentials,
same-UID fork, live launching parent/reap/death route, inherited FD3/CLOEXEC-before-
worker/concurrent exec, installed controller/Owner/observer source/entry, target/
PostgreSQL/SQL/observer OS absence, SSH collection forced command or full host
qualification is supplied. The preparation SSH policy is not relabeled collection
SSH admission. No catalog fixture or two-install role/OID result. Actual source,
package/kernel/profile provenance remains required for each later measurement and
collection candidate. Complete LC/FC/PO/BK/RS/C/M/resource/schema/runtime/operator/
public/browser/performance/release gates stay open. AWS comparison and dedicated
AMD64 performance remain deferred; TCG supplies no physical performance evidence.

## Review and later manual commands

The candidate builder needs a fresh private output and the existing verified Go
archive. After the PR's candidate and plan are reviewed/merged, use the pinned
artifact with the existing isolated Python/runtime and fresh private attempt:

```sh
.tools/venv/bin/python3 -I tools/catalog-builder.py measure-packet \
  --measurement-artifact /path/to/pinned/catalog-native-packet-measurement-freebsd-amd64.test \
  --images /path/to/reviewed/local-bsd/freebsd \
  --packages /path/to/admitted/runtime-archives \
  --allowed-signers /path/to/owner/allowed-signers \
  --private-output /path/to/new/private-attempt
```

This is an explicit bounded experiment, not a new CI/native dispatch, service,
paid automation or routine full-suite run. The subsequent execution issue/evidence
must retain each actual failed/skipped/result and teardown; this review issue
closes only its exact candidate/plan outcome on maintainer merge.

## October 15 replacement review

Core #262 admitted the original p4 candidate, whose exact pin and unexecuted
build evidence remain at that reviewed revision. The October 14 FreeBSD p5
notices change the current preparation target. This replacement requires exact
p5, without a patch-range fallback or execution of the stale p4 profile. It also
includes the current compiled controller fixtures from merged Core #264; their
source/test-main/binary changes require a new independently reviewed pin.

The [replacement review](../../testing/M2-native-packet-p5-candidate.md) records
all six current advisories/errata, complete source-delta bounds and fresh offline
reproduction. Source comparison supplies expectations, not native ABI proof.
No VM or measurement is run while preparing this replacement. Maintainer merge
of the exact replacement source/build/binary/plan precedes its bounded execution;
all six cases and original execution/teardown limits above remain required.

## Exact environment admission replacement

[Core #267](https://github.com/gonz0w/aervium-core/issues/267) executed the prior
admitted p5 candidate after fresh same-lease preparation and a zero-finding final
audit. It exited 1 at the combined entry-profile guard before all six cases.
Independent complete teardown and unchanged inputs were confirmed. That generic
failure does not disclose UID or environment values; no primitive or corrected
native result is inferred.

[Core #268](https://github.com/gonz0w/aervium-core/issues/268) corrects the
order-sensitive comparison while retaining the same exact entries/values and all
other guards, commands, cases and bounds. This new signed source/build/binary/plan
requires maintainer review/merge before another native execution. The earlier
candidate, failed experiment and private recovery evidence remain historical;
there is no silent retry or changed-profile fallback.

## Explicit root launcher replacement

[Core #270](https://github.com/gonz0w/aervium-core/issues/270) ran the merged #269
candidate on a fresh fully prepared p5 lease. UID/eUID, exact environment, Dir `/`
and exact kernel guards passed; capture or the strict complete root credential
profile then refused before all six cases. No raw credential fields were emitted.
Independent complete teardown and unchanged inputs passed. This does not identify
which unreported field or capture condition failed and supplies no primitive pass.

[Core #271](https://github.com/gonz0w/aervium-core/issues/271) makes the pre-harness
UID/GID/group selection explicit using the existing base chroot utility and
numeric 0 arguments above. Official default-group and launcher sources supply a
source-derived inherited-group failure condition and exact selection semantics;
they are not measurements of the failed process. Root/taint/group checks and the
independent one-group SCM_CREDS2 oracle are unchanged. The six cases, original
30-second host/20-second test/five-second pair bounds and all BU checks remain.
No account database is changed; there is no new launcher binary or native fallback.

Although the compiled Go inputs and binary can remain identical, the changed
host command/plan/test sources require a new signed source/build/pin review and
maintainer merge before another fresh same-lease experiment. No guest probe,
changed-candidate execution or silent retry occurs in this replacement PR.

## Record-semantics replacement

[Core #273](https://github.com/gonz0w/aervium-core/issues/273) executed merged
Core #272's exact root launcher and candidate after fresh audited preparation.
Every entry guard passed and all six subtests ran. ABI, LIMITS, RIGHTS and CANCEL
completed without reported failure; TRUNCATION failed its first raw receive
predicate and EMPTY_EOF failed its first empty receive predicate. Their actual
tuples were not emitted. Later oversized/empty endpoint and shutdown checks after
those Fatal calls were not run. The aggregate profile remains failed; independent
complete cleanup/input checks passed. Earlier failed receipts remain historical.

[Core #274](https://github.com/gonz0w/aervium-core/issues/274) replaces those two
source-derived hypotheses with exact short-read/tail/control-only predicates
above. FreeBSD's selected seqpacket path shares stream receive logic rather than
atomic-discard semantics; zero data can leave credentials without a data EOR
marker. The raw test alone drains one retained byte to observe it. Production
endpoint acceptance/rejection is unchanged: complete EOR, credentials and 1–1024
bytes required, no reassembly and no control-only-to-EOF fallback. Portable faults
also confirm failed endpoints never consume a queued tail. Source diagnosis is
not a native dump or passing replacement observation.

The fixed root launcher, six case names, two-pair cap, original pair/test/host/BU
bounds and all custody/audit/teardown gates remain. There is no extra guest probe
or retry during this review. Updated test/profile/plan sources and a new reproduced
binary require signed exact source/build/pin review and maintainer merge before a
future fresh experiment. No installed/catalog collection is admitted. In particular,
the measurement base chroot lookup chain does not satisfy LC03/04's separate
installed entry/private-account-file absence requirements.

## Cleanup-scope replacement

[Core #278](https://github.com/gonz0w/aervium-core/issues/278) ran the unchanged
#275 candidate on a fresh fully prepared p5 lease after #277 recovery review.
All six case bodies reached completion without raw predicate failures. The two
multi-pair cases failed only at their deferred whole-registry assertion; exact
output and outer teardown/input checks are retained in the dated observation.
Aggregate qualification remains failed, not a six-case pass.

[Core #279](https://github.com/gonz0w/aervium-core/issues/279) corrects cleanup
attribution: each pair verifies its own release and known descriptors; a final
case cleanup, registered first, requires the entire registry empty after every
pair has joined. Go's LIFO cleanup ordering otherwise makes the second pair's
cleanup see its still-live sibling. No cleanup failure is waived or unrooted.
Both two-pair native cases remain the exact regression; the corrected binary has
not executed. All case bodies, kernel/entry/profile predicates, no-reassembly/EOF
rules, six names, two-pair cap and original deadlines remain unchanged. Exact
signed source/build/pin review and maintainer merge precede another experiment.
