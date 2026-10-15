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
