# M2 chroot and duplex-pipe profile candidate — October 18

Review [Core #300](https://github.com/gonz0w/aervium-core/issues/300), parent
[#110](https://github.com/gonz0w/aervium-core/issues/110). Requirements
M2-STATE-002, M2-UPGRADE-002, M2-OPS-002, M2-BUDGET-001. This batch combines the
[actual #298 diagnostic observation](M2-native-fd-diagnostic-observation-2026-10-18.md),
source-backed profile corrections, independent guards, fault coverage and exact
build evidence. **Every corrected-candidate native case remains NOT_RUN.**

Authority: proposed exact correction to the existing
[measurement plan](../milestones/M2-bootstrap-control-plane/native-fd-measurement-plan-v1.md)
and [FD01–FD13 Test Design](../milestones/M2-bootstrap-control-plane/catalog-fd-measurement-test-design-v1.md),
admitted LC/FC/BU and approved PRD/EDD/TDD. The
[structured receipt](M2-native-fd-profile-candidate-2026-10-18.json) and
[fixed new pin](../milestones/M2-bootstrap-control-plane/native-fd-measurement-candidate-v1.json)
bind source, compiler, reproducibility, artifact and module/license evidence.

## Two source-derived assumptions and independent guards

The actual CHILD_LAYOUT_PSEUDO result identifies a failed predicate class, not a
particular row, pathname, prison state or access value. Immutable FreeBSD source
`893c7c99b60dd500a1ad30de667713e2400de15a` independently explains why the old
helper model is wrong. [pwd_chroot](https://github.com/freebsd/freebsd-src/blob/893c7c99b60dd500a1ad30de667713e2400de15a/sys/kern/kern_descrip.c#L4314)
can initialize pwd_jdir outside a jail, and the exporter emits it independently
of actual credential prison state. The corrected helper requires exactly
cwd/root/chroot-jdir/text pseudo rows; missing, duplicate, trace, TTY and unknown
rows still reject. Row -3 proves neither jail status nor vnode/path identity.

Independently require a successful actual zero from the literal kernel
`security.jail.jailed` at entry and around every measurement table capture.
The [kernel handler](https://github.com/freebsd/freebsd-src/blob/893c7c99b60dd500a1ad30de667713e2400de15a/sys/kern/kern_jail.c#L4769)
reads the calling credential's prison status. Go's bounded name-to-MIB and exact
four-byte status read reject errors/size mismatch; any nonzero uint32 rejects,
including unknown values. Native functions fix both actual readers; portable
fault callbacks are synthetic and confer no kernel authority. No jail is created
and no status/namespace/account/group is modified.

Invalid/unbounded/canceled contexts cannot enter those callbacks. Changed status,
partial capture or cancellation returns whole zero. Initial-status, capture and
final-status callbacks blocked through cancellation must actually return; late
zero/nil cannot revive success or enter later work. No retry, cached status,
context renewal or atomic namespace/history claim. FD export remains one fixed
self-only read; raw scratch and detached table limits are unchanged.

[Anonymous-pipe creation](https://github.com/freebsd/freebsd-src/blob/893c7c99b60dd500a1ad30de667713e2400de15a/sys/kern/sys_pipe.c#L502)
initializes both endpoints read/write. Require exact translated FREAD|FWRITE (3)
for all three stdio rows, permitting only the existing NONBLOCK bit to vary.
Reject one-way/missing/append/other flags. Actual held pipes and inherited stdio
also require independent Fstat pipe type and F_GETFL O_RDWR access mode (2),
separately from CLOEXEC readback. Stream wiring and marker/EOF tests are protocol
observations, not kernel read-only/write-only permission boundaries.

Trace/TTY, stdio type/access/duplicate and guarded jailed-status failures have
fixed redacted classes. Unknown/private/malformed/multiple/oversized child output
still yields only CHILD_UNCLASSIFIED. No raw table, PID, descriptor/path/credential
inventory or spawn/kernel error is printed. The rest of the root/p5 profile,
env/argv/Dir, runtime kqueue, extra-descriptor policy, six-case success output,
original case/child/test/host bounds and actual process/pipe/watch/close joins stay
unchanged. No installed or product caller is introduced.

## Exact unexecuted candidate and checks

Signed/DCO source `e55be7af8864c94581dba139da7ca3e6ab89f33c`, **113 selected
inputs**. Two new exclusive clean fresh-cache offline builds (attempts 3 and 4)
produce identical **9,257,935-byte** FreeBSD/amd64 binaries, SHA-256
`b34203bde65f0b8615c84f3987e577600ecbea6c6537ac7ebbefbc9455e1f3b7`.
All **15,657 compiler/archive files** are authenticated before and after each
build; actual signed archive, source ancestry and generated test-main bytes are
bound. Target, compiler, build/entry arguments, environment and positive output
profiles are unchanged. Measurement uses only Core/standard library, CGO off,
zero external runtime modules.

Initial build attempts 1 and 2 refused because an untracked observation JSON was
staged before their clean-worktree final check. That file was moved to private
staging; both refusal logs/artifacts remain excluded from qualification. No
attempt was resumed or overwritten. Only clean builds 3 and 4 supply reproduction
evidence, and public evidence was staged after they completed.

Local repository/lint/**117 foundation tests**/secrets, focused race/actual host
exec/redaction faults, independent pseudo/access vectors, kernel-status error/
change/pending-cancel/zero-result models, host/FreeBSD vet/static analysis and
exact native binary vulnerability scan pass. The isolated observer independently
reconciles **117 copied inputs**, four runtime/fifteen selected external modules,
unchanged notices/frozen worker and seven unexecuted builds. Its six production
library archives are identical to the prior candidate; its separate test binary
is not the measurement pin. Required CI and human admission belong to the PR.

All six corrected-candidate cases, including SELF_TABLE, are **NOT_RUN**. The pin
retains native_executed=false, native_result=null, installed_tool_admission=null.
Exact maintainer source/build/plan/pin review and merge precede fresh same-lease
upkeep, one invocation and independent teardown. No changed guest execution or
diagnostic probe accompanies this batch; no native correction is claimed passed.

Full installed entry/FD/SSH/loader/account/source/parent/target/process, PostgreSQL/
library/SQL/backend/server, two-install and LC/FC/PO/BK/RS/C/M/resource/catalog/
schema/runtime/operator/public/browser/release gates stay open. AWS comparison
and dedicated AMD64 performance remain deferred. No runtime dependency,
workflow, service, deployment or live-system change is added.
