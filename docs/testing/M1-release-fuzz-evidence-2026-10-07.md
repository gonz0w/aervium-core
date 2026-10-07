# M1 merged-candidate extended fuzz checkpoint — 2026-10-07

All eleven declared Core/Conformance targets passed at least ten minutes of
mutation on the deliberately selected maintainer-merged pair. There were
**321,010,512 executions** and **6,659 total mutation-engine seconds**, with no
reported assertion failure, crash or generated source regression. The
[aggregate evidence](M1-release-fuzz-evidence-2026-10-07.json) includes independent post-run verification.
This passes the extended fuzz checkpoint, not complete native/M1/C1/C2 acceptance.

## Exact input and provenance

| Input | Value |
| --- | --- |
| Run | `m1-local-candidate-fuzz-20261007T181156Z` |
| Started / ended UTC | `2026-10-07T18:12:34.537902+00:00` / `2026-10-07T20:04:28.684815+00:00` |
| Core | `34a0f0635980f5dd1a2b07cf21cf7cf5d189d3fc`, maintainer-merged Core #53 |
| Conformance | `99928f8f71bde59e7744e185c79c2aaf50bed035`, maintainer-merged Conformance #99 |
| Tracked source files | 160 Core; 247 Conformance; all exact Git blobs verified |
| Combined source manifest SHA-256 | `87a7a02d9642dfabf26b9f2911a4843b7a9db50fc4ba1dc313f21ffb31bee676` |
| Core Go/fixture aggregate SHA-256 | `7c0ef0870334a34831e41a90ef8ec325de7fb7e324658b5fe3bf7770c86d9e3a` |
| Conformance Go/fixture aggregate SHA-256 | `ddbfc9ec79cb1068462472260abc96ffb6f271b296f732b694233168583e17b6` |
| Conformance module lock SHA-256 | `429a278860367c8285c33d221b3b58b47bdc504f1f7d928bbfbcaaa6463df1f6` |
| Host | macOS 27.0 build 26A5421a; Darwin 27.0.0 arm64 |
| Toolchain | Go go1.27.1; all 15,639 installed/copied distribution files verified |
| Official archive SHA-256 | `ee215d57e0ec269c60cc9ceca68e6bda321ba9ee5afe24f4b0988703c2d87d12`; previously authenticated pinned archive reused and reverified |
| Workers | Four per target; `GOMAXPROCS=4`; targets sequential |
| Requested / minimum mutation | 605 / 600 seconds per target; inner and outer deadline 900 seconds |
| Generated cache | Empty isolated initial caches; final corpus manifests independently verified |

| Target | Observed mutation seconds | Executions | Outcome / exit |
| --- | --- | --- | --- |
| core `FuzzAuthorization` | 605.0 | 54,333,225 | PASS / 0 |
| core `FuzzCanonicalQuery` | 605.0 | 53,161,073 | PASS / 0 |
| core `FuzzQueryDecode` | 605.0 | 34,697,139 | PASS / 0 |
| core `FuzzXMLResponses` | 606.0 | 816,066 | PASS / 0 |
| core `FuzzPolicy` | 606.0 | 32,735,990 | PASS / 0 |
| core `FuzzTrust` | 605.0 | 49,594,841 | PASS / 0 |
| core `FuzzResourceARN` | 606.0 | 11,360,988 | PASS / 0 |
| core `FuzzMarker` | 605.0 | 18,555,231 | PASS / 0 |
| conformance `FuzzUniqueJSON` | 605.0 | 11,472,254 | PASS / 0 |
| conformance `FuzzQueryErrorEnvelope` | 605.0 | 23,210,386 | PASS / 0 |
| conformance `FuzzQuerySuccessEnvelope` | 606.0 | 31,073,319 | PASS / 0 |

Every declared target appears exactly once. Independent verification checks
complete Git/source/seed inventories, archive/distribution hashes, source
stability, baseline completion, progress and final PASS/exit, sequential start/end
order, generated-corpus and private-log digests, and populated module-cache
verification. Preparation, execution and verifier hashes are retained. The
private source snapshots remain unchanged; no raw payloads, credentials, fixture
responses, signing headers or private logs are published.

The [release inventory](release-fuzz.md) supplies requirement mappings and semantic
limits. These are synthetic component/client-parser targets, with no AWS calls or
developer TLS process. No new target, parser, seed, dependency or product code was
introduced by this evidence change. Host execution counts are not performance
measurements; this shared macOS machine is not the dedicated FreeBSD environment.

## Qualification boundaries

The [native investigation](local-native-budgets-2026-10-07.md) records the separate
FreeBSD SDK package timeout and the unqualified concurrent CLI deadline attempt.
Their failures are not converted into passes by this fuzz result. The isolated
native-runner correction was prepared after these immutable fuzz snapshots;
this receipt does not claim execution at its changed Python-harness commit or
at a later merge. Native qualification must be repeated with the reviewed runner.

Evidence review remains with the maintainer. Required AWS reference observations,
dedicated AMD64 performance, complete final-candidate/artifact review and M1/C1/C2
promotion remain unfulfilled. Historical October 3/4 records retain their older
exact sources and are not overwritten. Core #18 tracks final release acceptance.
