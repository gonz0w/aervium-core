# Reviewed artifact action update — 2026-10-15

This owner-authored handoff replaces [Dependabot #136](https://github.com/gonz0w/aervium-conformance/pull/136).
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
[its bot candidate](https://github.com/gonz0w/aervium-core/pull/263).
Historical evidence keeps the versions it actually used. Roll back through a
reviewed PR restoring the prior action pin; no state migration is involved.

## Conformance full-race checkpoint repair

Initial replacement `62a8e37eb078c8419ce8b1f51126b6f003635087` passed ordinary
Go tests (the probe package took 277.177 seconds), then exhausted the existing
30-minute race-package deadline in
[run 38743019976](https://github.com/gonz0w/aervium-conformance/actions/runs/38743019976).
The stack was in the existing user-name preservation fault oracle; the artifact
uploader had not run. The attempt supplies no completed race/fuzz/cross-build
qualification. It is retained as a failed checkpoint, not retried unchanged.

`tools/go-race-full.py` now obtains the race-enabled compiled inventory via
`go test -race -json -list . ./...`, requires successful package completion and
unique canonical case names, and partitions every sorted package inventory into
at most two alternating batches. Coverage verification rejects missing/duplicate
cases or packages, including empty packages. Anchored selections retain every
subtest and every seed of each listed fuzz target; benchmarks remain excluded,
as in the original ordinary race invocation. Tests retain `-count=1` and the
30-minute deadline. At most two processes run concurrently using the existing
four-worker Go wrapper, within the unchanged 45-minute required job. All batch
results are joined and any failure/exception fails the full checkpoint.

The actual compiled inventory contains 139 top-level tests/fuzz targets/examples
across 10 packages, split into 12 batches (the probe batches have 69 and 68 entries).
CI prints the complete names, inventory SHA-256, counts and individual exits.
Five regressions exercise incomplete/malformed/duplicate inventories, omissions,
double assignment, empty packages, seeds/examples, failure propagation, complete
joining and the concurrency bound. The full required CI run remains the execution
evidence; planning and these orchestration fixtures are not a passing SDK result.

[Canonical local-CI guidance](local-ci.md) records this complete-coverage strategy.
Ordinary whole-repository tests, static/security/signing-vector checks, three
bounded fuzz targets and BSD cross-builds remain in the full lane. Focused lane
selection and budgets, Go sources/modules, product/API behavior, native/release
acceptance and the paid hosted opt-in remain unchanged. No new workflow, service
or runtime dependency is added. Reverting the orchestration restores the prior
single-package invocation and its observed timeout limitation.
