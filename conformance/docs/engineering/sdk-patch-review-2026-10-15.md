# Grouped SDK patch review — 2026-10-15

Owner: @gonz0w. Review the five overlapping Dependabot candidates
[Conformance #137](https://github.com/gonz0w/aervium-conformance/pull/137),
[#138](https://github.com/gonz0w/aervium-conformance/pull/138),
[#139](https://github.com/gonz0w/aervium-conformance/pull/139),
[#140](https://github.com/gonz0w/aervium-conformance/pull/140) and
[#141](https://github.com/gonz0w/aervium-conformance/pull/141) as one coherent
owner-authored update. The bot candidates stopped at the self-hosted owner guard;
those failures do not establish dependency compatibility. The guard and required
checks remain unchanged. Only the maintainer reviews and merges the replacement.

## Pins, provenance and license

| Direct module | Previous | Reviewed |
| --- | --- | --- |
| AWS SDK root | v1.47.1 | v1.47.3 |
| credentials | v1.20.6 | v1.20.9 |
| IAM | v1.64.1 | v1.64.4 |
| STS | v1.51.1 | v1.51.4 |
| Smithy | v1.28.2 | v1.28.5 |

All four SDK module tags resolve to
[`c8f4a4457aa933bd6c8ce60bc2ca2a0599b77478`](https://github.com/aws/aws-sdk-go-v2/tree/c8f4a4457aa933bd6c8ce60bc2ca2a0599b77478).
Smithy's tag resolves to
[`d1674d5cae602456a2d026e44fb4e434893e7012`](https://github.com/aws/smithy-go/tree/d1674d5cae602456a2d026e44fb4e434893e7012).
The [receipt](sdk-patch-2026-10-15-receipt.json) records the exact selected versions,
Go checksum database verified archive/module sums and Apache-2.0 license hashes.
Review uses the actual module paths/tags and checksum-verified source trees;
some bot body comparison links select unrelated service tags with the same
version numbers and are not authoritative review evidence.

The five required indirect SDK patches are configsources v1.5.6, endpoints/v2
v2.8.6, v4a v1.5.6, accept-encoding v1.13.21 and presigned-url v1.14.6.
The graph retains ten linked modules and fourteen selected modules. Credentials'
requirements also select IMDS v1.20.3, signin v1.10.4, SSO v1.38.4 and SSOOIDC
v1.43.4; none of those packages is linked by the Conformance commands. The static
provider and signer source are unchanged. No default configuration loader,
credential discovery, metadata request, framework, service or platform dependency
is introduced. The isolated analyzer module and toolchain pins remain unchanged.

## Relevant source behavior

The SDK root, credentials and five indirect linked modules change version metadata
and module requirements, without other runtime Go changes. IAM and STS change
only version metadata and generated response deserializers: an existing raw HTTP
response is now closed even when a downstream deserializer/interceptor returns
an error. Transport errors without an HTTP response retain their error path.
Serializers, operation models, static provider and SigV4 signer are unchanged.
See the [SDK fix](https://github.com/aws/aws-sdk-go-v2/commit/3207b1c183816ea5106e437b57f7327f223d5e5e)
and the exact release sources above; the receipt lists changed source files.

[Smithy's patch comparison](https://github.com/aws/smithy-go/compare/v1.28.2...v1.28.5)
adds underlying drain/close errors to HTTP warnings, modeled JSON error-message
casing support and related schema/header decoding fixes. Generated dense-map
handling retains null-valued entries with the value's zero value. Our independent
oracle remains IAM/STS Query XML; this update does not adopt JSON, CBOR or another
service protocol. It also reverts the earlier trailing-slash JoinPath change for
S3 compatibility. Explicit loopback endpoints, root Query paths, exact six-vector
comparison and existing transport/field/error regressions check our scope.
Raw SDK warnings remain private; published operator reports contain case booleans,
not raw transport errors, responses or credentials.

## Validation and boundaries

The receipt records a macOS arm64 public SDK/operator run against clean merged
Core `980cceaf5d30aa8953968dccbb14773c2c78a96c`, using Go 1.27.2 and the updated
Conformance module locks. All 180 existing cases must pass, including private
audit redaction/pair checks, process shutdown and fixture deletion. This is local
portable integration evidence, not a new native or personal-testing receipt.

Required full CI for the signed replacement includes foundation checks, exact
six-vector comparison, module verification, vet, Staticcheck, govulncheck, gosec,
all ordinary and batched race tests, three bounded fuzz targets, FreeBSD
amd64/arm64 and OpenBSD amd64 cross-builds. Exact source head/run results belong
in the replacement PR; a pending run is not a pass. No extra case inventory or
new workflow is introduced. Optional dependency-review remains subject to the
existing subscription limitation; skips are not successful advisory reviews.

Earlier BSD, extended-fuzz, CLI artifact and release qualification records retain
their actual old pins. AWS comparison and dedicated AMD64 performance remain
deferred; no AWS calls, VM run, hosted dispatch or acceptance closure is part of
this update. Broader gates use Refs. Rollback is a reviewed PR restoring go.mod
and go.sum together; removing the SDK still requires replacing/removing the
approved official client oracle and reviewing its signing fixtures.

## Initial CI timeout and smaller batches

[The first full run](https://github.com/gonz0w/aervium-conformance/actions/runs/38762993368)
at signed Conformance `6f94aa25d4df931c081ecb89a3e8847d69fe4923` passed ordinary
tests, foundation, signing and analysis checks. The complete compiled race
inventory contained 139 top-level cases across ten packages, digest
`48b52df42f7ae4b12478f422ad988fac669d98aa3f3d422c919a18c3e4dcea53`.
The 69-case probe batch passed in 617 seconds; the other 68-case batch hit its
30-minute aggregate deadline while user-policy-count subtests were running.
The failed run did not reach bounded fuzzing or cross-builds and is not a full
qualification pass. No individual assertion failure was reported before timeout.

Divide each package into at most four smaller alternating batches, retaining
at most two concurrent processes, all top-level cases/subtests/fuzz seeds/examples,
empty-package checks, exact count/digest verification, failure propagation and
the existing per-batch/outer deadlines. The observed inventory now requires
four probe batches of 35/34/34/34 cases and fourteen batches overall; it still
covers the same 139 cases exactly once. A foundation regression checks that a
larger package uses four bounded complete selections, including its seed/example
and the empty package, while existing tests retain failure/concurrency guards.
No Go assertion, fixture, test scope or fuzz duration changes. The replacement
PR records the final exact-head CI result separately; this failed attempt remains
historical evidence.
