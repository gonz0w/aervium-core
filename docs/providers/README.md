# Provider management standard

This repository pins Suite Standards revision
`f1f26ea8405c774cf7e2c09bdfc6568b35316e65` for provider management 1.0 only.
The [protocol](v1/protocol.md), [schema](v1/v1.schema.json),
[examples](v1/examples.json) and [guide](v1/README.md) are unchanged
snapshots of `docs/providers/v1/` at that revision. The
[license](v1/LICENSE) comes from its repository root.

Verify the [digests](SHA256SUMS) from this repository's root with
`(cd docs/providers && shasum -a 256 -c SHA256SUMS)`. This checks the
local files against the reviewed manifest. Upstream access is unnecessary.
The source repository is private. Maintainers with access must compare each
file to the exact commit in `gonz0w/suite-standards` on every update.

Propose protocol edits upstream. Refresh all five files, revision and digests
together in a reviewed change. Check the paired messages in their respective
directions and reject invalid cases before adoption. Preserve independent
product acceptance, local authorization and unrelated standards pins. This
design reference grants no runtime access or implementation approval.
