# M1 Query success-envelope fuzz checkpoint — 2026-10-04

The additional Conformance `FuzzQuerySuccessEnvelope` target passed ten minutes
of mutation against the exact maintainer-merged checkpoint below:
**38,168,821 executions**, PASS/exit zero, with no reported fuzz assertion
failure, crash or generated source regression. This adds evidence for the eleventh
target tracked in [Core #18](https://github.com/gonz0w/bsdcloud-core/issues/18).
Maintainer evidence review and the intentional final eleven-target candidate refresh
remain separate gates. M1 and C1/C2 release acceptance remain open.

## Exact source and toolchain

| Input | Recorded value |
| --- | --- |
| Run ID | `m1-query-success-fuzz-20261004T162316Z` |
| Core source context | `0446793ed07742800513e21925b2966deff0d18a`; merged [PR #30](https://github.com/gonz0w/bsdcloud-core/pull/30) |
| Executed Conformance source | `a293d412956522c79a4196cf4a3ad1faa7af7878`; merged [PR #31](https://github.com/gonz0w/bsdcloud-conformance/pull/31) |
| Source manifest SHA-256 | `a89870084e8dcb7154063b2bb86981379141cfdb9002b1b9698d71fce9bfc0b2` |
| Core tracked Go source aggregate SHA-256 | `dfe4e54e360e5f74733ceac8464d9da3b3b7bf167cccbb90c4de82bbd3f9ad70` |
| Conformance tracked Go/root-fixture aggregate SHA-256 | `4b35eb311980916f5eb929e387510095fda81084183a78f77271a4a5ae4add41` |
| Core go.mod SHA-256 | `bfec2dc8285c5fbdada38261fa1a237b4f9d616e1613a7bd04219368deb1c192`; standard library only, no go.sum |
| Conformance go.mod SHA-256 | `249994db5f75e8b606079c539ff74bfdd862d0529ad5060fce24ce50bd77da82` |
| Conformance go.sum SHA-256 | `8ddffdace44802f2c1985558c447aa8325cd0a65bc395e8afef15e4ef9338fa4` |
| Toolchain | Go 1.27.1; Python 3.14.7 |
| Pinned official archive | [Darwin arm64 Go archive](https://go.dev/dl/go1.27.1.darwin-arm64.tar.gz) |
| Archive SHA-256 | `ee215d57e0ec269c60cc9ceca68e6bda321ba9ee5afe24f4b0988703c2d87d12` |
| Distribution manifest SHA-256 | `5cda8505f16420651f061b02353c686add7b6d3850f42427dd8dd6f4cd5d462b`; all 15,639 files matched |
| Go executable SHA-256 | `132b69336a1f809932a8a20b0201dbbb980e86e3a323ae32e893639d83d71598` |
| Host | macOS 27.0 build `26A5421a`; Darwin 27.0.0 arm64 |
| Kernel | `Darwin Kernel Version 27.0.0: Tue Aug 11 22:05:44 PDT 2026; root:xnu-13432.1.9~3/RELEASE_ARM64_T6050` |
| Resources | 18 logical CPUs, 128 GiB; four workers, GOMAXPROCS=4 |

Every tracked regular file, including seeds, was compared with the exact Git
commit blob before staging an isolated source copy. Independent post-run checks
reverified those Git blobs, both copied source trees, absence of unexpected
source files, all Go distribution files, the downloaded archive and generated
corpus digest. Both populated module caches passed `go mod verify`. Core is
recorded source context; no Core target or developer server ran in this checkpoint.

The isolated generated fuzz cache started empty. The child environment allowed
system PATH, private temporary storage, locale and bounded traceback settings,
plus the reviewed Go wrapper variables. Ambient credentials, profiles and proxies
were excluded. Network activity was limited to the verified toolchain archive
and locked module retrieval. No AWS calls or infrastructure provisioning occurred.
Python helper bytecode writes were disabled from preparation through verification.

## Target result

| Package / target | Baseline seeds | Fuzz seconds | Wall seconds | Executions | Generated cache files | Result / exit |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| Conformance internal/probe / FuzzQuerySuccessEnvelope | 24 | 600 | 614.674 | 38,168,821 | 321 | PASS / 0 |

Started: `2026-10-04T16:23:45.868066+00:00`. Ended: `2026-10-04T16:34:00.550107+00:00`.

```sh
sh tools/go.sh test ./internal/probe -run '^$' -fuzz '^FuzzQuerySuccessEnvelope$' -fuzztime=10m -parallel=4 -timeout=15m
```

The runner enforced a 900-second outer deadline and an 8-MiB private-output
bound. Go's observed mutation duration excludes baseline coverage; command wall
time includes compilation and module retrieval. Independent verification checked
the private log's digest, PASS and final progress counters against this record.
The [aggregate JSON](M1-query-success-fuzz-evidence-2026-10-04.json) retains commands, timestamps, source/module/
toolchain digests, empty/final corpus manifests, producer-script hashes and
post-run verification. Raw synthetic payloads, corpus files and output remain
private and are excluded from committed evidence.

## Coverage and acceptance limits

This target exercises bounded synthetic client-side XML admission under
M1-QUERY-001. The corpus includes 23 valid operation shapes and malformed XML.
Accepted bodies must retain listener, action, HTTP status and request-ID bindings.
The [focused contract](https://github.com/gonz0w/bsdcloud-conformance/blob/a293d412956522c79a4196cf4a3ad1faa7af7878/docs/testing/query-success-contract.md)
describes the parser limits and regression coverage. Fuzzing makes no Core
imports or network calls; it does not test product serialization, run the
180-case SDK or 77-case recovery workloads, or establish AWS equivalence.

The [2026-10-03 nine-target record](M1-release-fuzz-evidence-2026-10-03.md) and
[later error-target checkpoint](M1-query-error-fuzz-evidence-2026-10-04.md) remain
immutable and cover their older candidates only. This single-target run does not
combine those records into a full eleven-target run of one candidate.
Refresh all eleven targets against the intentional final reviewed candidates, with
final native SDK/operator, CLI/dependency, authorized bounded AWS reference,
field-level traceability and release-artifact review. The dedicated amd64
performance measurement remains deferred by the maintainer; its budget is
unchanged. This macOS arm64 run supplies no native BSD or performance acceptance.
Signed source documentation records checkpoint evidence, not a release attestation.
