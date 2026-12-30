# Go dependency review — M1 first slice

The [October 8 selected-candidate artifact review](M1-artifact-review-2026-10-08.md)
records clean binary provenance, the ten linked/fourteen selected SDK modules,
all selected module license hashes and refreshed runtime vulnerability scans.
It retains the private CLI approval limits and separate final acceptance gates.

Owner: @gonz0w. Decision date: 2026-10-01. Toolchain: Go 1.27.1, BSD-3-Clause,
archive hashes in `tools/go-artifacts.json`. All downloads are isolated in ignored
`.tools/`; Go's checksum database and committed go.sum files verify modules.

Core's runtime module has zero third-party dependencies. The Conformance runtime
uses the official AWS Go SDK and Smithy modules (Apache-2.0), implementing the
independent client/signing oracle adopted in Core PR #4. Their complete versions
and sums are locked in Conformance's go.mod/go.sum. They support the selected Go
BSD targets; cross-builds check that assumption. Replace/remove them when changing
the official client oracle, with fixture regeneration and review.

Analysis tools are isolated in `tools/go-tools/go.mod` and its go.sum; none are
linked into Core or Conformance executables:

| Tool | Pin | Upstream license | Purpose |
| --- | --- | --- | --- |
| Staticcheck | honnef.co/go/tools v0.8.1 | MIT | Focused Go correctness analysis |
| govulncheck | golang.org/x/vuln v1.8.0 | BSD-3-Clause | Reachable runtime/module vulnerability review |
| gosec | github.com/securego/gosec/v2 v2.29.0 | Apache-2.0 | Focused source security checks |

The gosec module brings a large development-only transitive set, including AI
SDKs. No AI analysis/autofix flags or API keys are enabled; analysis runs locally
on `cmd` and `internal` source only. Each tool is independently replaceable; a
future pin update reviews its lockfile and scope. Binaries build from the locked
module graph using the pinned Go compiler; no unpinned `go install @latest`.

The runtime govulncheck scans returned no findings on 2026-10-01. CI repeats these
scans against the public vulnerability database; results can change. This is not
a claim that the analysis tools' entire transitive graph is vulnerability-free.
Dependabot monitors root and isolated tool modules weekly. License/source evidence:
[Go](https://go.dev/LICENSE), [Staticcheck](https://github.com/dominikh/go-tools),
[Go vulnerability tool](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck),
[gosec](https://github.com/securego/gosec),
[AWS SDK Go v2](https://github.com/aws/aws-sdk-go-v2),
[Smithy Go](https://github.com/aws/smithy-go).

## Step 2 IAM SDK adoption

IAM v1.64.1 is the already approved official client candidate (Apache-2.0), added
for independent user/key/inline-policy wire and error decoding. Its module and
go.mod sums match Core's reviewed module-checksums.json; root v1.47.1, STS v1.51.1
and Smithy v1.28.1 stay unchanged. The locked runtime graph now contains nine
AWS/Smithy modules. Unit/race, vulnerability/security analysis, fixture checks
and selected BSD builds pass; the local SDK lifecycle executes on macOS arm64.
No module is added to Core's standard-library-only runtime.

## Development tooling security patch

The development-only gRPC dependency is pinned to v1.83.2 to address
[CVE-2026-84445 / GHSA-2v4p-qf9q-27wj](https://github.com/grpc/grpc-go/security/advisories/GHSA-2v4p-qf9q-27wj).
The upstream patch fixes a missing-authority panic in xDS servers. The analyzer
binaries do not run xDS servers, and this module is absent from both runtime
graphs. The patch retains gRPC's Apache-2.0 license and existing analyzer versions;
Go's checksum database verifies the replacement lockfile entries. Rebuild and
rerun the three locked analyzers after updating the tooling graph.

## Manual client workflow static provider — 2026-10-07

The workflow helper adds the official `credentials` module **v1.20.6**
(Apache-2.0, owner @gonz0w) to use `NewStaticCredentialsProvider` as required by
TDD T5. Its immutable upstream tag resolves to
`52ba2565aefa81106ba8aca112e7c42176cc28a7`; Go's checksum database and the committed
module/archive sums verify the source. The provider's `static_provider.go` uses
only `context` and the already pinned SDK `aws` package. It retains the supplied
key, secret and token without discovery, refresh, metadata calls or a client-side
expiration shortcut. The official provider sends the expired session to the
server, which must reject it. Core retains zero third-party runtime dependencies.

This extends the adopted official SDK oracle rather than introducing a framework
or service. A local custom provider would violate the approved workflow rule.
The existing root v1.47.1, IAM v1.64.1, STS v1.51.1 and Smithy v1.28.1 pins stay
unchanged. The linked helper uses ten AWS/Smithy modules, one more than the prior
client. The selected module graph also declares IMDS v1.20.1, signin v1.10.1,
SSO v1.38.1 and SSOOIDC v1.43.1 through the credentials module's requirements;
none of those packages is imported or linked by this static-provider helper.
No default config loader or discovery provider is constructed.

The module is maintained in the same AWS SDK repository/release process and
carries no Linux or container dependency. Required BSD cross-builds validate
portability. Vulnerability/static checks cover the selected code; the upstream
SDK uses its documented security reporting process. Review this pin together
with the client graph when upgrading; remove it by removing the manual helper
or selecting a newly approved official static provider. The PR's lockfiles,
provider wire/token regression and analysis results are the adoption evidence;
this review does not clear the separately accepted AWS CLI artifact risks.

## Smithy runtime patch — 2026-10-08

Owner: @gonz0w. Advance the already adopted Apache-2.0 Smithy runtime from
v1.28.1 to **v1.28.2**, immutable source
`9b28af0b8afffb9debb149a07df6fc40edc6e529`. The
[upstream change](https://github.com/aws/smithy-go/compare/v1.28.1...v1.28.2)
fixes endpoint-host validation allocations, trailing slash joining, event-stream
error/race handling and malformed event-stream/CBOR decoding panics. Our Query
clients use HTTP transport; they do not adopt event streams or CBOR. The root
module's go.mod is unchanged (Go 1.24 minimum, no added runtime modules), and
IAM/STS generated models and the other SDK pins stay unchanged. No new framework,
service, platform assumption or license is introduced. BSD cross-builds and the
existing SDK signing/wire regressions remain required.

Go's checksum database verified the module/archive sums recorded in
[the patch receipt](smithy-1.28.2-checksums.json). Historical design/research and
qualification records keep v1.28.1 as their actual input. The patch extends the
existing dependency adoption; it does not transfer prior native/extended-fuzz
acceptance to the updated client. Roll back through a reviewed PR restoring both
go.mod and go.sum. Removal still means replacing/removing the official client
oracle, with reviewed fixture regeneration.

## Grouped SDK runtime patches — 2026-10-15

The [grouped patch review](sdk-patch-review-2026-10-15.md) advances the already
adopted SDK root to v1.47.3, credentials to v1.20.9, IAM to v1.64.4, STS to
v1.51.4 and Smithy to v1.28.5, including five required indirect SDK patches.
The [module/source receipt](sdk-patch-2026-10-15-receipt.json) records all fourteen
selected modules and the ten linked by Conformance commands, with verified sums
and Apache-2.0 license hashes. Historical sections and qualification records above
retain their actual inputs. The six signing vectors remain unchanged; native,
extended-fuzz and final-candidate acceptance do not transfer to these new pins.

## SDK client update — 2026-11-29

The five direct module pins and five indirect updates in `go.mod` select the
ten external modules used across the nine Conformance commands. Go’s checksum
database matched all twenty archive and manifest hashes. The SDK root changed
how its SigV4 signer encodes query parameters. The updated signer reproduced
the six signing fixtures and three query-order fixtures byte for byte.
[Combined dependency review](https://github.com/gonz0w/aervium-core/pull/340#issuecomment-7264488433)

## Current development analyzers

The [combined analyzer review](../../../docs/engineering/go-dependencies.md#combined-analyzer-update-for-core-and-conformance)
supersedes the original tool versions above. The [isolated analyzer module](../../tools/go-tools/go.mod)
shares Core's analyzer requirements and checksums. The client SDK remains in
the separate [Conformance module](../../go.mod).

## Conformance client review — 2026-12-30

[Core #454](https://github.com/gonz0w/aervium-core/pull/454) includes every
module and checksum addition from [#453](https://github.com/gonz0w/aervium-core/pull/453)
and [#455](https://github.com/gonz0w/aervium-core/pull/455). The SDK root moves
to v1.51.1, credentials to v1.22.2, STS to v1.57.2 and Smithy to v1.31.2.
IAM stays at v1.64.9. The SDK's Go 1.25 minimum fits the pinned Go 1.27.5
toolchain. The [credentials changelog](https://github.com/aws/aws-sdk-go-v2/blob/credentials/v1.22.2/credentials/CHANGELOG.md)
describes cache refresh changes. The client workflow still supplies a static
provider. No new credential source or live AWS call is required.

The [module and fixture receipt](sdk-review-2026-12-30.json) records the
14 selected modules and their Apache-2.0 license digests. In an isolated
cache, compare the archive and manifest sums from the Go checksum database
with `go mod download -json all` and run `go mod verify`. Downloading all
modules adds eight sums for IMDS, Signin, SSO and SSOOIDC. Offline
`go mod tidy` restored the proposed 20 entries. On macOS arm64, building
all nine commands with a read-only module file and inspecting each with
`go version -m` confirmed ten linked modules across the binaries. The
four additional modules appeared in none of them.

Run the built signing-vectors command and the query-order generator's
`main.go` from the Conformance module so both use this candidate's SDK.
The six signing cases matched both reviewed copies byte for byte. The
three query-order cases matched Core's separate fixture. Both generators
retain historical version strings. The binary metadata establishes the
linked versions independently. These local checks do not establish BSD
qualification or transfer earlier native results.
