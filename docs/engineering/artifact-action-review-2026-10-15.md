# Reviewed artifact action update — 2026-10-15

This owner-authored handoff replaces [Dependabot #263](https://github.com/gonz0w/aervium-core/pull/263).
The bot candidate stopped at the existing maintainer trust guard before checkout;
those failed checks supply no test evidence. The replacement uses a signed,
author-matching DCO commit and remains subject to required checks and maintainer
review/merge. The guard and CI profile selection remain unchanged.

## Reviewed input and compatibility

Both optional BSD evidence-upload steps advance `actions/upload-artifact` from
v7.0.1 (`043fb46d1a93c77aae656e7c1c64a875d1fc6a0a`) to v7.0.2
(`cf430e030ddbb5b0abf93d22962f4752f3646cd9`). The workflow diff exactly matches
the two pin changes proposed by the bot; no other workflow setting changes.

The [upstream release](https://github.com/actions/upload-artifact/releases/tag/v7.0.2)
and [complete comparison](https://github.com/actions/upload-artifact/compare/043fb46d1a93c77aae656e7c1c64a875d1fc6a0a...cf430e030ddbb5b0abf93d22962f4752f3646cd9)
were reviewed. `@actions/artifact` advances from 6.2.0 to 6.3.1 with refreshed
bundles, lockfile and dependency license metadata. Bundled changes include
HTTP 429 retry handling, positive integer Retry-After seconds, a 120-second
cumulative retry-wait bound, sanitized orchestration user-agent metadata and
UTF-8 external-download filename handling. The existing job timeout still bounds
execution; no new download/merge step is introduced by this repository change.

The exact old/new `action.yml` files are byte-identical (SHA-256
`c5979822866a72362e609844b6ebe77d4b7e759af68cc1c2c425dcf51481fab4`),
retaining Node 24, the same inputs and entrypoint. The exact MIT LICENSE files are
also byte-identical (SHA-256
`3e855ffa704114a51628ef8f0bf3aeb41728adf9d9070e263bf58aa5640b0eb5`).
This is an existing CI dependency update; no product/runtime dependency changes.

## Evidence boundary and recovery

Local foundation/lint/tests/secret checks and the required exact-candidate CI
results are recorded in the replacement PR. The existing selector requires full
Go validation for workflow changes; it is not weakened for this update. No extra
native, hosted or AWS dispatch is needed to validate these two pin edits.

Hosted execution remains an explicit paid opt-in, default false. Existing
`archive: true`, exact sanitized JSON paths, hidden-file inclusion, missing-file
rejection, 30-day retention, permissions and runner configuration remain unchanged.
This source/compatibility review is not a successful hosted upload or native
acceptance receipt. The existing hosted first-launch provenance blocker and all
other native, performance, release and deferred AWS limits remain open.

The paired repository receives the same reviewed action pin through its own
owner-authored PR, replacing
[its bot candidate](https://github.com/gonz0w/aervium-conformance/pull/136).
Historical evidence keeps the versions it actually used. Roll back through a
reviewed PR restoring the prior action pin; no state migration is involved.

## Core CI controller-fixture repair

The first owner-authored replacement at
`27b03f0912138e33e1b84b9fd88b85823974f6ef` failed ordinary Go tests in
[run 38743014216](https://github.com/gonz0w/aervium-core/actions/runs/38743014216).
The artifact uploader had not executed. Controller success/fault fixtures could
fail during their first peer, and the server-stop test then waited for a callback
that the failed controller never invoked, causing the ten-minute package timeout.
Repeated focused runs reproduced the earlier failure. Temporary stack diagnostics
located rejection in the framed client's Arrival observer while a real command
write had not yet committed; those diagnostics are not part of this change.

The admitted [Arrival contract](../../internal/catalogworker/arrival.go) deliberately
rejects responses observed before a successful write commit, even when a fast
real child already read the command. Production code and that fail-closed rule
are unchanged. The controller fixtures now explicitly schedule stdout observation
after commit using a test-only Arrival wrapper and context-bounded gate. Real
child bytes, subprocesses, framing, writes and cleanup remain in use; this timing
seam cannot qualify native write/reply causality. Lifecycle callback waits also
fail on controller completion/cancellation and release possible late callbacks
before synchronous cleanup, instead of waiting indefinitely for unreachable entry.

A deterministic regression holds an actual command-write return until the child
has replied: successful commit permits the held observation; a failed write
cannot authorize it. The existing production `TestFramedReplyBeforeWriteCommit`
remains required and unchanged. Focused repetition/race results and final full CI
are recorded in the PR, preserving the failed first run.

The earlier native packet measurement pin retains its exact historical source
and unexecuted artifact; it is not silently requalified by these test changes.
The changed test inventory requires a freshly reproduced, reviewed pin before a
later experiment from this new tree. No guest experiment or native result is
claimed by this CI repair.
