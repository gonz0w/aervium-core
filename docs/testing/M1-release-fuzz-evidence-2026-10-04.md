# M1 eleven-target extended fuzz evidence — 2026-10-04

All eight Core and three Conformance targets passed in one sequential run against
the exact maintainer-merged pair below. The run produced **368,727,058 executions**
and 6,657 seconds of observed mutation (110 minutes 57 seconds), with no reported
assertion failure, crash or generated source regression. Independent verification
checks every declared target, source, toolchain, duration, private log and corpus.
This records the current merged-checkpoint refresh for [Core #18](https://github.com/gonz0w/bsdcloud-core/issues/18).
Maintainer evidence review and intentional final release-candidate acceptance
remain separate; M1 and released C1/C2 remain unclaimed.

## Exact inputs and environment

| Input | Recorded value |
| --- | --- |
| Run ID | `m1-eleven-target-fuzz-20261004T210730Z` |
| Core | `092dba2335546c77ce75a62ce6f4d1b39938e369`; merged [PR #38](https://github.com/gonz0w/bsdcloud-core/pull/38) |
| Conformance | `8cc2213896d5d96a7db543d47d3634712491eae9`; merged [PR #39](https://github.com/gonz0w/bsdcloud-conformance/pull/39) |
| Run interval (UTC) | 2026-10-04 21:08:02 to 22:59:39; per-target timestamps in JSON |
| Candidate role | Reviewed merged checkpoint; final release-candidate selection/refresh remains separate |
| Host | macOS 27.0, build `26A5421a`; Darwin 27.0.0 arm64 |
| Resources | 18 logical CPUs, 128 GiB; four workers and `GOMAXPROCS=4` per target |
| Test tools | Go 1.27.1, Python 3.14.7 |
| Source manifest SHA-256 | `9a1c7d01ab84716d76e460a40df58d76fde23a80cb5e4df913c707bc62a5031f` |
| Exact tracked files | 138 Core and 135 Conformance; all match Git blobs |
| Core tracked Go/fixture aggregate SHA-256 | `dfe4e54e360e5f74733ceac8464d9da3b3b7bf167cccbb90c4de82bbd3f9ad70` |
| Conformance tracked Go/fixture aggregate SHA-256 | `ad3af47c855732dd17d9987eee9864e61e6a1b1d4c8c292410904fc4e69adfed` |
| Core go.mod SHA-256 | `bfec2dc8285c5fbdada38261fa1a237b4f9d616e1613a7bd04219368deb1c192`; standard library only, no go.sum |
| Conformance go.mod SHA-256 | `249994db5f75e8b606079c539ff74bfdd862d0529ad5060fce24ce50bd77da82` |
| Conformance go.sum SHA-256 | `8ddffdace44802f2c1985558c447aa8325cd0a65bc395e8afef15e4ef9338fa4` |
| Official toolchain archive | [Go Darwin arm64 archive](https://go.dev/dl/go1.27.1.darwin-arm64.tar.gz) |
| Toolchain archive SHA-256 | `ee215d57e0ec269c60cc9ceca68e6bda321ba9ee5afe24f4b0988703c2d87d12` |
| Complete distribution manifest SHA-256 | `5cda8505f16420651f061b02353c686add7b6d3850f42427dd8dd6f4cd5d462b`; all 15,639 files match the verified archive |
| Go executable SHA-256 | `132b69336a1f809932a8a20b0201dbbb980e86e3a323ae32e893639d83d71598` |

Each clean source snapshot contains every tracked regular file, including inline
Go seeds and tracked fixture data. Every file was compared with its exact Git
blob before staging and independently after the run. Both copies were checked
before and after execution; no Git history, checkout credentials or prior
fuzz-generated corpus was transferred. Each populated module cache passes
post-run `go mod verify`. The official archive digest, complete archive member
manifest and isolated installed distribution were independently reverified.

The child environment allows only system PATH, private temporary-directory,
locale and bounded traceback settings, plus the reviewed Go wrapper variables.
Ambient credentials, profiles and proxies are excluded. Network activity is
limited to verified toolchain and locked module retrieval. No AWS calls, CLI
execution, TLS process launch or infrastructure provisioning occurs.

## Per-target results

All targets ran sequentially from their own repository roots with `-run '^$'`,
exact `-fuzz '^TARGET$'`, `-fuzztime=10m5s`, `-parallel=4` and `-timeout=15m`.
The extra five requested seconds give seed-start timing headroom; acceptance
still independently requires at least 600 seconds after baseline completion.
The runner enforces a separate 900-second outer deadline and 8-MiB private output
bound. All targets completed their baseline and exited zero with PASS. Each
starts with an empty isolated generated-corpus cache; final cache hashes and
counts are independently checked. No stop, resume or crash retry occurred.

| Repository/package | Target | Mutation seconds | Wall seconds | Executions | Generated cache files | Result / exit |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| core `internal/sigv4` | `FuzzAuthorization` | 605 | 613.399 | 61,790,371 | 220 | PASS / 0 |
| core `internal/sigv4` | `FuzzCanonicalQuery` | 605 | 606.447 | 53,599,384 | 181 | PASS / 0 |
| core `internal/queryapi` | `FuzzQueryDecode` | 605 | 606.306 | 40,681,401 | 149 | PASS / 0 |
| core `internal/queryapi` | `FuzzXMLResponses` | 605 | 606.482 | 1,300,842 | 109 | PASS / 0 |
| core `internal/policy` | `FuzzPolicy` | 605 | 606.295 | 41,964,109 | 579 | PASS / 0 |
| core `internal/policy` | `FuzzTrust` | 605 | 606.515 | 47,891,203 | 575 | PASS / 0 |
| core `internal/policy` | `FuzzResourceARN` | 606 | 607.456 | 23,479,446 | 267 | PASS / 0 |
| core `internal/identity` | `FuzzMarker` | 605 | 606.483 | 22,089,422 | 69 | PASS / 0 |
| conformance `internal/probe` | `FuzzUniqueJSON` | 606 | 620.497 | 17,085,675 | 576 | PASS / 0 |
| conformance `internal/probe` | `FuzzQueryErrorEnvelope` | 605 | 606.459 | 26,630,418 | 390 | PASS / 0 |
| conformance `internal/probe` | `FuzzQuerySuccessEnvelope` | 605 | 606.281 | 32,214,787 | 319 | PASS / 0 |

The [machine-readable evidence](M1-release-fuzz-evidence-2026-10-04.json) records
commands, requirement families, per-target start/end times, baseline timing,
empty/final generated-corpus digests, private output hashes, producer script
hashes and independent post-run verification. Target order and nonoverlapping
timestamps were verified; all eleven declarations match the [current inventory](release-fuzz.md).
Raw synthetic logs, payloads and generated corpus stay private. Only aggregate
results and reviewed digests are published.

## Acceptance boundaries

This is a single current eleven-target checkpoint. The historical
[nine-target run](M1-release-fuzz-evidence-2026-10-03.md) and separate
[error](M1-query-error-fuzz-evidence-2026-10-04.md)/[success](M1-query-success-fuzz-evidence-2026-10-04.md)
checkpoints remain immutable and distinct. This macOS mutation run is separate
from [native BSD evidence](M1-native-evidence-2026-10-04.md), whose exact sources
are Core `6103870188939e422aa22fe62979cbe3d27ab4dd` and Conformance
`97dfeec0b77b1fd773477b6aec9e44131c88497f`. Those BSD sources are parents of the
respective documentation merges tested here; this report does not extend native
exact-candidate execution to their later SHAs.

This evidence commit changes documentation after the tested checkpoint. Later
documentation/squash/release revisions do not inherit exact-candidate execution.
Final release acceptance requires an intentional reviewed pair and any required
fuzz/native refresh, plus remaining supported-input/default/reference traceability,
CLI/dependency/workflows, separately authorized bounded AWS reference and release
artifacts. Dedicated amd64 performance remains deferred at the maintainer's
request with its approved budget unchanged. This macOS host is ineligible for
that FreeBSD environment; execution counts and durations are not latency/RSS
measurements. These records are source documentation, not release attestations
or proof that every possible input is correct.
