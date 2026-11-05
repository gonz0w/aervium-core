# M1 lost-response recovery

Approved scope: Core design PR #4, PRD-M1-007 / IAM-ATOMIC-001.
Tracking: [Conformance #19](https://github.com/gonz0w/aervium-conformance/issues/19).

```sh
make go-build
bin/recovery-probe -server /absolute/path/to/aervium-core/bin/aervium-dev
```

This operator suite launches a fresh reviewed Core process, uses its protected
bootstrap fixture and the locked official IAM/STS SDK, and reports 77 fixed case
booleans. It imports no Core packages and reads no private store. Explicit CA,
literal loopback authorities, static credentials, no proxies/ambient discovery,
redirect refusal, bounded request/readiness/run deadlines and private cleanup
apply. No AWS calls, CLI execution or new dependencies.

## Before request completion

For CreateUser, CreateRole, CreateAccessKey, PutUserPolicy, PutRolePolicy,
UpdateAssumeRolePolicy, DeleteUser and DeleteRole, construct and sign a complete
request with the official signer, serialize its full Content-Length, send only
half the body, and close the TLS write direction. Keep the read direction long
enough to require a correlated HTTP 400 / InvalidParameterValue response before
closing the socket. This acknowledgement is a processing barrier, not a sleep.
Public reads then require absent new objects/keys, preserved existing policy/trust
and retained objects targeted for deletion. This is TLS half-close/truncated-body
evidence, not a claim about every possible RST or cancellation ordering.

## After commit

A dedicated one-attempt SDK transport retains all existing endpoint/CA guards
and disables keep-alives. It privately receives a bounded successful response,
checks namespace/action/request-ID correlation and connection-close semantics,
closes the body/connection, then returns a fixed injected transport error to the
application SDK. The SDK never receives the response for deserialization. Raw
response bytes and observations remain in memory only; no audit/debug capture is
published. Unit regressions reject unsuccessful, uncorrelated, malformed,
oversized, wrong-action/namespace or nonclosing responses as commit evidence.

This is deliberate response withholding at the client transport boundary after
observed success, not a timing guess or a simulation that suppresses the request.
Require exactly one transport attempt. Public reads reconcile creates, deletes,
policy replacements and trust replacements. Repeated user/role creates return
duplicate errors; changed policies cause modeled denial, and supported restores
provide positive controls. Delete/recreate returns new immutable IDs. No public
ClientToken or invented retry idempotency is added.

## Lost access-key secret

The fault observer can inspect the original successful key response privately to
prove its commit and scan subsequent public reads; the application SDK receives
no key or secret. ListAccessKeys identifies the orphan through metadata only and
must never repeat the captured secret or a SecretAccessKey field. A repeated
create allocates a distinct second key; the lost key consumes quota and a third
create rejects. Delete both orphan/retry allocations, prove their credentials are
invalid, rotate to a fresh key with a different secret, and verify its identity.
A second metadata-only wire read must still disclose none of the three secrets.

The lost-secret recovery is deletion/rotation, not retrieval. This suite does not
claim perfect memory zeroization or cover every concurrent quota/audit failure;
those remain Core component evidence. Public cleanup removes all test keys,
policies, users and roles before child shutdown and fixture/root removal. The
report is published only after finalizers complete.

For the real-process integration regression:

```sh
AERVIUM_RECOVERY_SERVER=/absolute/path/to/aervium-core/bin/aervium-dev \
  sh tools/go.sh test -race ./internal/probe -run '^TestResponseRecovery' -count=1
```

Normal unit CI skips external-process integration without the explicit Core
binary. BSD cross-builds include the executable. The paired Core native runner
requires all 77 distinct successful recovery cases and its executable hash in a
separate redacted report, alongside 180 SDK/diagnostic, 60 reset and 181 isolation
cases. Final release candidates require fresh exact-SHA evidence. Invalid startup,
distinct-revision upgrade/rollback, CLI review/workflows, bounded AWS reference,
extended fuzz and measured performance remain open before C1/C2 release claims.
