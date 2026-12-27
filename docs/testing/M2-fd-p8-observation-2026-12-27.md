# FreeBSD p8 descriptor qualification, December 27, 2026

**Passed for the six root self-test cases only.** This execution receipt
records the single authorized attempt for [#302](https://github.com/gonz0w/aervium-core/issues/302)
under [#110](https://github.com/gonz0w/aervium-core/issues/110).
The [prior entry refusal](M2-fd-entry-2026-12-26.md) and earlier failed
observations stand. No attempt was retried.

## Inputs and results

After [#482](https://github.com/gonz0w/aervium-core/pull/482) merged and
[main CI passed](https://github.com/gonz0w/aervium-core/actions/runs/52113470919),
the owner authorized one disposable run under the
[measurement plan](../milestones/M2-bootstrap-control-plane/native-fd-measurement-plan-v1.md).
Both offline builds, 212 signed inputs, the four runtime archives and the
read-only image verified before execution. The [candidate record](https://github.com/gonz0w/aervium-core/blob/8792676f86f9251c7fc32533586466ba2a6de202/docs/milestones/M2-bootstrap-control-plane/native-fd-measurement-candidate-v1.json)
retains its original compile-only status.

| Binding | Git object or SHA-256 |
| --- | --- |
| Signed source | `c3b8e1d54b0d85accf0efae14941211bd1b24c5b` |
| Signed candidate | `8792676f86f9251c7fc32533586466ba2a6de202` |
| Merged main | `62fcab0346f86c4e2d3fc69d188aaea1fb0354af` |
| Common tree | `fa74ee30cce4bfb4c58f20c36a79a5e4293ddbdb` |
| Candidate record | `bff07369e57b0d484e38a68dfaea5bd2e7613b63cccbf3372f0c5ca6d58deada` |
| Test binary | `47716b5544e1e66570e5ce96edc37e00592c29f856748927cbdf0bbedbfa9245` |
| QEMU | `25afcb2986e4a0f2c567de17273f55de3c99792b78a07c99e923bb62024c088f` |
| Baseline | `1009c8d1a644e661a8858bf8151bc141de930c5302f861d76377be0cb8e0f788` |
| Audit database | `08ce9270c2f1f707e38d096ffc58aba1d1ffe9893eb356a6de2dc762a7f2af68` |
| Exact successful output | `dc8f33f648b8daf0d8b78319e7d8cb03a18569daff81be4f9fc4fa1c0e0a93da` |
| Worker receipt | `85d3fe74e2adecc8ab83360befc20d65b954174b3e8f1b55bbe5f67985ab5f33` |
| Campaign receipt | `f53863ea0081fed25d86896f8094897254e47de57be6d620d4bc6eb4ef414597` |

The installed kernel, running kernel and userland reported FreeBSD
15.1-RELEASE-p8 after upkeep and reboot on amd64. All 19 linked library
digests matched the [runtime record](M2-postgresql-18.7-refresh-2026-11-29.md).
The final audit of 504 packages passed using the database fetched at
2026-12-27T14:10:21Z. The staged binary exited zero with empty stderr
and the exact pinned output.

| Case | Result |
| --- | --- |
| SELF_TABLE | PASS |
| STDIO_EXEC | PASS |
| FD3_ADOPT | PASS |
| WORKER_NO_LEAK | PASS |
| CONCURRENT_EXEC | PASS |
| EXTRA_REJECT | PASS |

## Teardown and limits

Both receipts passed. Independent verification checked all 65 pairs of
command streams, 66 owned waits, joined I/O, the terminal group observation
and sole reap. The original processes were absent at observation. The owned
loopback endpoint refused connection and temporary authentication was removed.
The source, binary, runtime archives and baseline remained unchanged. The
disposable copies were removed. Historical teardown of four earlier process
groups remains unknown.

The result establishes the measured descriptor primitives. Independent
installed entry, SSH, loader and worker evidence, two fresh installations,
complete catalogs for both peers, resource and cleanup checks and the final
operator comparison remain open. No catalog baseline, activation, service
startup or further execution is authorized by this receipt.
