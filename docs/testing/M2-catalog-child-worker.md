# M2 fixed child worker and local collection

Component [Core #289](https://github.com/gonz0w/aervium-core/issues/289), batched
with child source/entry [#286](https://github.com/gonz0w/aervium-core/issues/286)
and [#287](https://github.com/gonz0w/aervium-core/issues/287) in
[Core PR #288](https://github.com/gonz0w/aervium-core/pull/288).
Requirements M2-STATE-002, M2-UPGRADE-002, M2-OPS-002, M2-BUDGET-001;
[LC07–12](../milestones/M2-bootstrap-control-plane/catalog-installed-fixture-custody-v1.md),
[LC Test Design](../milestones/M2-bootstrap-control-plane/catalog-installed-fixture-custody-test-design-v1.md),
[process Owner](../milestones/M2-bootstrap-control-plane/catalog-role-process-owner-v1.md)
and approved PRD/EDD/TDD remain authoritative. Related components are delivered
in one review batch; broad #76/#104/#105/#106/#110 gates remain open.

## Fixed launch and actual Start

The private FreeBSD/amd64 constructor first acquires fixed native child custody,
then authenticates the root admit before its worker factory. It supplies its own
concrete kernel, source, inherited descriptor and process providers; there is no
exported override. The worker command uses only
`/usr/local/libexec/aervium-schema-role-worker-v1`, exactly
`aervium_runtime` or `aervium_migrator`, and the effective original attempt's
minimal positive absolute Unix-nanosecond deadline. First admission may tighten
that original deadline; serialization does not renew it. Working directory is
`/`; environment is exactly PATH=/usr/bin:/bin, LANG=C and LC_ALL=C. No shell,
lookup, extra argument, inherited environment, ExtraFiles, credential override,
SysProcAttr, CommandContext cancellation or WaitDelay is admitted.

A registered client owns the factory and all six explicitly created pipe ends
before launch. New guards revalidate held sources, kernel self/parent and fd3
before preparation, immediately before actual Start and after actual Start
returns, including failed/uncertain returns. Command shape is checked at
preparation and around Start (including after the pre-Start guard). The factory
waits for actual Start, its post-guard and parent copies of child pipe ends to
join. An asynchronous factory return or nil Start error cannot supply this
proof. Cancellation cannot fabricate a pending Start or source callback's return;
a late returned process remains owned, killed and Waited by the existing client.
Raw command/spawn/Wait errors never reach the result.

The original child endpoint is already CLOEXEC and separately joined by inherited
custody. Held source descriptors use the existing native CLOEXEC opener. No source,
target or bridge is passed to the worker. This establishes construction intent,
not a complete native runtime FD inventory or observed inheritance guarantee.
Absolute-path execution with pre/post source hashes is not atomic
path-to-executed-bytes binding against a malicious trusted root.

The frozen worker is unchanged: 14,323,979 bytes, SHA-256
`c47d209f1d8f1ba9e21348a7b3db9caed0f26fea6e0ea08163d9d537007fb603`.
Expected bytes come from the previously admitted bundle policy, never the observed
worker's own hash. B00/R00–03, the worker module/import/license graph and all
existing packet/command/stdio limits remain unchanged.

## Collection and independent joins

Local collection composes the existing packet Owner, Session and semantic role
collector for either peer. Root admission, five command permits/acknowledgements,
actual worker ready/closed/EOF/empty stderr/zero Wait and seven packets in each
direction remain independently checked. The role collector closes its Session;
the outer collection then closes the child custody before returning its detached
1005-byte role slice and digest. Any admission, source, stream, process, protocol,
deadline or final-close failure replaces the result with its zero value. In
particular, normal worker/packet completion does not publish a result while a
source close is pending; late nil after cancellation cannot restore success.
Failed combined attempts and uncertain source resources retain their strong roots.

A successful local result remains provisional to the root controller's independent
semantic validation, actual observer SQL/driver/OS absence, full PG/server/socket
custody and host/VM teardown predicates. Nothing writes stdout or installs a tool
here; no executable entrypoint calls the constructor.

## Verification and limits

Host integration uses actual subprocess pipes and Wait with the existing
independently encoded test worker for both peers and the independent role golden.
Only a private test Start seam temporarily substitutes that host executable;
the fixed installed path is never executed on the host. Source/ACL/kernel/parent/
packet observations remain synthetic, including the existing explicit synthetic
bundle-tool substitution after real metadata parsing. They provide scheduling,
failure and cleanup evidence, not native source authority.

Regression coverage includes exact command and hostile override vectors; command
mutation during pipe preparation or the final guard; each Start guard failure;
pending actual Start and post-Start capture through cancellation/GC; partial Start,
actual child reaping, stderr/read/Wait/pipe-close failures; source substitution
before/after Start; normal and failed source close; and publication blocked through
pending final source close, including late nil after cancellation. Successful
collection checks both peers, the exact golden/digest, seven-by-seven packet
accounting and release of the confirmed child root. Unsupported native composition
refuses; valid native construction is not executed by host tests.

For [Core #322](https://github.com/gonz0w/aervium-core/issues/322), the final-source
fixture defers an idempotent callback release before any fatal path can invoke
synchronous cleanup. A bounded synthetic regression retains an injected exchange
error across Goexit, demonstrates the old blocked cleanup with test-owned rescue,
and checks release-before-cleanup ordering. The publication assertions, packet
deadline and production code are unchanged.

Run 46314340859 reported the root exchange error after cleanup was repaired.
Holding the first real command write open in the same host fixture reproduced
that error while the parent context was live. The worker had replied, but the
client had not committed command 0, so its arrival guard rejected the reply.
The CI log records the error without the underlying event order. The final-join
regression now makes the first write wait for the pipe reader to receive reply
bytes. The existing fixture barrier lets the client observe those bytes after
write commit. Both the normal and cancellation cases still check publication
while the final source close is blocked and verify each source closes once.

Foundation checks, focused race integration and host/FreeBSD source/static/
vulnerability checks accompany the change. The FreeBSD/amd64 test binary is
cross-built only. Required conservative full PR CI supplies the exact signed
candidate's broader suite, 17 fuzz lanes, three BSD builds and isolated worker/
observer checks. No extra workflow, runtime module, installed service or live-system
change is introduced.

Complete runtime FD inventory/entry syscall tracing, installed controller/Owner/
observer build and module/license/binary authority, actual observer adapter,
PostgreSQL executable/library/foreground server/live socket, same-VM preparation/
SSH/key/host supervision and exact measurement-plan review still precede any new
guest execution. Then two fresh installations/different actual OIDs and the full
LC/FC/PO/BK/RS/C/M/catalog/runtime/resource/release gates remain. Earlier root-only
packet receipts cannot qualify these changed child/launch components. AWS
comparison and dedicated AMD64 performance remain deferred.
