# M1 extended fuzz evidence — 2026-10-03

All nine declared component/harness targets passed at least ten minutes of
mutation against the reviewed merged checkpoint below. The run produced
**316,582,471 executions**, with no
reported fuzz assertion failure, crash or generated source regression. This
records the extended checkpoint run for [Core #18](https://github.com/gonz0w/bsdcloud-core/issues/18).
Maintainer evidence review and final-release-candidate refresh remain separate;
M1 completion and C1/C2 compatibility are unclaimed.

## Exact inputs and environment

| Input | Recorded value |
| --- | --- |
| Run ID | `m1-release-fuzz-20261003T221403Z` |
| Core | `4c427f282fb2447b020ac7da177558c0017dda02`; merged [PR #25](https://github.com/gonz0w/bsdcloud-core/pull/25) |
| Conformance | `77ad6c2fe28c53b00edb361c3e4e635d40313f25`; merged [PR #26](https://github.com/gonz0w/bsdcloud-conformance/pull/26) |
| Candidate role | Reviewed merged checkpoint; final release candidate refresh remains separate |
| Host | macOS 27.0, build `26A5421a`; Darwin 27.0.0 arm64 |
| Kernel | `Darwin Kernel Version 27.0.0: Tue Aug 11 22:05:44 PDT 2026; root:xnu-13432.1.9~3/RELEASE_ARM64_T6050` |
| Resources | 18 logical CPUs, 128 GiB; four Go workers and `GOMAXPROCS=4` per target |
| Test tools | Go 1.27.1, Python 3.14.7 |
| Source manifest SHA-256 | `a37311e7e0a2d9f71613045bf45ea39598fdaddab508b97d197b0ce10a0f20b4` |
| Core tracked Go/fixture aggregate SHA-256 | `dfe4e54e360e5f74733ceac8464d9da3b3b7bf167cccbb90c4de82bbd3f9ad70` |
| Conformance tracked Go/fixture aggregate SHA-256 | `fde9b76df28855e8dab0caa462321aac97ac5f36f51e404231117958b9817370` |
| Core `go.mod` SHA-256 | `bfec2dc8285c5fbdada38261fa1a237b4f9d616e1613a7bd04219368deb1c192`; standard library only, no `go.sum` |
| Conformance `go.mod` SHA-256 | `249994db5f75e8b606079c539ff74bfdd862d0529ad5060fce24ce50bd77da82` |
| Conformance `go.sum` SHA-256 | `8ddffdace44802f2c1985558c447aa8325cd0a65bc395e8afef15e4ef9338fa4` |
| Official toolchain archive | [Go Darwin arm64 archive](https://go.dev/dl/go1.27.1.darwin-arm64.tar.gz) |
| Toolchain archive SHA-256 | `ee215d57e0ec269c60cc9ceca68e6bda321ba9ee5afe24f4b0988703c2d87d12` |
| Complete Go distribution manifest SHA-256 | `5cda8505f16420651f061b02353c686add7b6d3850f42427dd8dd6f4cd5d462b`; all 15,639 files matched |
| Go executable SHA-256 | `132b69336a1f809932a8a20b0201dbbb980e86e3a323ae32e893639d83d71598` |

The source manifest contains every tracked regular file from the clean exact
commits, including tracked seeds. Both source copies were hash-verified before
and after execution. No Git history, checkout credentials or prior generated
fuzz cache was transferred. The installed and isolated Go distributions matched
the retrieved pinned official archive. Independent post-run checks reverified
the source trees, all distribution files, archive and generated corpus digests.
`go mod verify` also passed against each populated post-run module cache.

The child environment allowed only system `PATH`, a private temporary directory,
locale and bounded traceback settings, plus each reviewed Go wrapper's variables.
It excluded ambient credentials, profiles and proxies. Network activity was
limited to verified toolchain and locked module retrieval. No AWS calls or
infrastructure provisioning occurred.

## Per-target results

Each target ran sequentially using its repository's wrapper, `-run '^$'`, its
exact `-fuzz '^TARGET$'`, `-fuzztime=10m`, `-parallel=4` and `-timeout=15m`.
The runner also enforced a 900-second outer deadline and private output bound.
Every target started with an empty isolated generated-corpus cache. Tracked
synthetic seeds remained part of baseline coverage. Go's reported fuzz phase
duration is recorded separately from command wall time; every baseline finished
and every target reached the full requested mutation duration.

| Repository/package | Target | Fuzz seconds | Wall seconds | Executions | Generated cache files | Result / exit |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| core `internal/sigv4` | `FuzzAuthorization` | 600 | 608.452 | 61,619,283 | 217 | PASS / 0 |
| core `internal/sigv4` | `FuzzCanonicalQuery` | 600 | 601.364 | 57,976,817 | 194 | PASS / 0 |
| core `internal/queryapi` | `FuzzQueryDecode` | 600 | 602.415 | 33,977,082 | 134 | PASS / 0 |
| core `internal/queryapi` | `FuzzXMLResponses` | 601 | 602.229 | 1,029,389 | 120 | PASS / 0 |
| core `internal/policy` | `FuzzPolicy` | 600 | 601.276 | 53,834,609 | 587 | PASS / 0 |
| core `internal/policy` | `FuzzTrust` | 600 | 601.383 | 52,813,786 | 579 | PASS / 0 |
| core `internal/policy` | `FuzzResourceARN` | 601 | 601.480 | 20,418,469 | 269 | PASS / 0 |
| core `internal/identity` | `FuzzMarker` | 600 | 601.756 | 20,127,594 | 72 | PASS / 0 |
| conformance `internal/probe` | `FuzzUniqueJSON` | 601 | 617.695 | 14,785,442 | 547 | PASS / 0 |

The [machine-readable evidence](M1-release-fuzz-evidence-2026-10-03.json) records start/end timestamps,
commands, requirement families, empty and final cache manifest digests, private
output hashes, producer script hashes and the independent post-run verification.
The [inventory/runbook](release-fuzz.md) defines each assertion and its limits.
Only aggregates and digests are published. Raw synthetic payloads, cache corpus
files and private output are excluded. Passing logs were removed after summary
collection, except the first log retained privately for the audit below.

## Evidence-runner correction

After `FuzzAuthorization` printed PASS and exited zero at 600 seconds, the
runner's unexpected-source-file guard stopped collection. The only file was
Python bytecode generated by importing the tracked native-evidence helper.
Local review verified its bytecode against that exact helper, rechecked every
copied source hash, found no generated fuzz regression and independently
confirmed the private log hash, Go PASS, exit zero and full duration.

The initial stop record was preserved. Only the verified runner-generated
bytecode was removed, bytecode writes were disabled, and the remaining eight
targets resumed. The first completed Go result was accepted after that review;
it was not rerun or presented as a crash retry. The JSON records the initial
evidence-guard classification, original/resumed producer hashes and audited
resolution. No product, target, dependency or seed change was made during this
run. All later source-file guards passed.

## Acceptance boundaries

These are native macOS extended mutation results, separate from the passing
[BSD seed/component/operator run 37156612455](https://github.com/gonz0w/bsdcloud-conformance/actions/runs/37156612455).
That BSD run used reviewed Core `3e4c43ec4a278d77a051cb5da2d5621d9dc83394`
and the same merged Conformance revision, with 192 current Core terminal
outcomes and all 788 separate SDK/operator assertions passing on each OS.
FreeBSD race checks passed; OpenBSD race is unsupported. This report does not
turn that reviewed head into exact merged-commit native execution evidence.

This documentation changes the source tree after the tested checkpoint. Final
release acceptance requires an intentional reviewed candidate and refreshed
fuzz/native evidence, plus the remaining CLI/dependency, bounded authorized AWS
reference, operation/field traceability and measured FreeBSD performance gates.
The macOS host is not the approved 2-CPU/2-GiB FreeBSD performance environment.
Execution counts and fuzz durations are not latency or memory measurements.
Reports are signed source documentation, not signed release attestations or
proof that every possible input is correct.
