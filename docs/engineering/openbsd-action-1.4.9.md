# Hosted OpenBSD 7.9 action update

The [manual BSD workflow](../../.github/workflows/bsd-smoke.yml) selects
OpenBSD 7.9 on amd64. The [v1.4.9 release](https://github.com/vmactions/openbsd-vm/releases/tag/v1.4.9)
changes the default to 8.0. Keeping the explicit release selects 7.9,
but its builder and helper still change. The [evidence collector](../../tools/native-evidence.py)
must use the hosted configuration when it records that run.

## Inputs for the two paths

| Input | Hosted GitHub workflow | Local QEMU |
| --- | --- | --- |
| OpenBSD release | 7.9 | 7.9 |
| Action revision in the report | [v1.4.9](https://github.com/vmactions/openbsd-vm/blob/f1ca8bc8ecc5b6ef7218e5b914836e067e1546d3/conf/7.9.conf) | [Original v1.4.8 provenance](https://github.com/vmactions/openbsd-vm/blob/5f7b2c933b8846a138361d6843c52af4bef5d945/conf/7.9.conf) |
| Builder | [2.1.1](https://github.com/anyvm-org/openbsd-builder/releases/tag/v2.1.1) | [2.1.0 with local image hashes](../../tools/local-bsd-images.json) |
| Helper | [anyvm.py 0.7.4](https://github.com/anyvm-org/anyvm/releases/tag/v0.7.4) | Local QEMU uses its own launcher |

The release metadata for `anyvm.py` gives SHA-256
`a1471b3238f367e10b92a47cb42a2ee868835d94a136c0fa9a02dee415b4db03`.
The hosted collector compares the helper with that digest before transferring
the source. The action itself has already started the guest at that point.
[First-execution verification](https://github.com/gonz0w/aervium-core/issues/76)
remains open. The hosted collector records the observed disk digest. Only the
local OpenBSD path checks the disk against the local image inventory.

## Compatibility and rollback

The [upstream comparison](https://github.com/vmactions/openbsd-vm/compare/5f7b2c933b8846a138361d6843c52af4bef5d945...f1ca8bc8ecc5b6ef7218e5b914836e067e1546d3)
includes a new optional cache key suffix, prepared-cache lookup changes and
bundled dependency updates. The workflow disables caching, sets `sync: 'no'`
and keeps the original CPU, memory and data directory. The [MIT license](https://github.com/vmactions/openbsd-vm/blob/f1ca8bc8ecc5b6ef7218e5b914836e067e1546d3/LICENSE)
is unchanged. The change introduces no product dependency.

The [fixture tests](../../tools/tests/test_native_evidence.py) check the workflow
pin, the two configurations and rejection of the previous helper. A real hosted
run still needs separate approval. Keep its evidence distinct from local and
historical results. To roll back, restore the previous action, hosted builder
and helper pins together with their fixture expectations. Leave the local
image inventory and FreeBSD settings intact.

[Original proposal](https://github.com/gonz0w/aervium-core/pull/331) · [Dependency handoff](local-ci.md#dependency-bot-handoff)
