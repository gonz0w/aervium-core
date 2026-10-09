# M1 patched eleven-target fuzz qualification — 2026-10-09

The [source-bound receipt](M1-release-fuzz-evidence-2026-10-09.json) passes all eleven
declared targets sequentially at merged Core `5a92996` / Conformance `d6755fb`
with Go 1.27.2. It records **432,914,293
executions** and **6660
actual mutation seconds**. Every target starts with an empty isolated generated
corpus, uses four workers and runs at least 600 mutation seconds.

| Repository | Target | Mutation seconds | Executions |
| --- | --- | ---: | ---: |
| core | FuzzAuthorization | 605 | 83,879,191 |
| core | FuzzCanonicalQuery | 605 | 71,697,161 |
| core | FuzzQueryDecode | 605 | 51,093,182 |
| core | FuzzXMLResponses | 606 | 1,070,776 |
| core | FuzzPolicy | 605 | 32,423,912 |
| core | FuzzTrust | 605 | 48,256,251 |
| core | FuzzResourceARN | 606 | 37,140,650 |
| core | FuzzMarker | 605 | 29,752,172 |
| conformance | FuzzUniqueJSON | 606 | 13,989,952 |
| conformance | FuzzQueryErrorEnvelope | 606 | 29,318,305 |
| conformance | FuzzQuerySuccessEnvelope | 606 | 34,292,741 |

Each command requests `-fuzztime=10m5s`, `-parallel=4` and `-timeout=15m`, with
an independent 900-second outer limit and 8-MiB private output bound. All targets
exit zero with completed baseline coverage and PASS; no crash/minimization or new
untracked source regression appears. Ambient credentials, profiles and proxies
are excluded. Only verified public tool/module retrieval uses networking.

The independent verifier rechecks all 440 exact source Git blobs, module locks,
the official archive and all 15,657 distribution files, the complete declared
target inventory, sequential timestamps and requested/actual durations. Private
log hashes, PASS/exit/progress, initial/final corpus hashes and populated module
caches also verify. Raw synthetic logs and generated inputs remain private.
Earlier Go 1.27.1 records retain their historical sources and compiler.

This is selected local developer qualification under the [approved fuzz plan](release-fuzz.md),
pending evidence review. It does not substitute for native or client execution,
personal testing, AWS reference or measured performance. The [combined receipt](M1-patched-local-qualification-2026-10-09.md)
keeps M1 and C1/C2 release acceptance open.
