# Go dependency review — M1 first slice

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

## Development tooling security patch

The development-only gRPC dependency is pinned to v1.83.2 to address
[CVE-2026-84445 / GHSA-2v4p-qf9q-27wj](https://github.com/grpc/grpc-go/security/advisories/GHSA-2v4p-qf9q-27wj).
The upstream patch fixes a missing-authority panic in xDS servers. The analyzer
binaries do not run xDS servers, and this module is absent from both runtime
graphs. The patch retains gRPC's Apache-2.0 license and existing analyzer versions;
Go's checksum database verifies the replacement lockfile entries. Rebuild and
rerun the three locked analyzers after updating the tooling graph.

## Combined analyzer update for Core and Conformance

The [Core analyzer module](../../tools/go-tools/go.mod) and
[Conformance analyzer module](../../conformance/tools/go-tools/go.mod)
resolve the same development tools under Go 1.27.5. This update supersedes
the original analyzer versions above. Product module files stay separate.

| Tool | Selected release | Compatibility review |
| --- | --- | --- |
| govulncheck | [v1.11.0](https://github.com/golang/vuln/compare/v1.8.0...v1.11.0) | Updates shared Go dependencies. Both modules select x/tools v0.54.0. |
| gosec | [v2.30.0](https://github.com/securego/gosec/compare/v2.29.0...v2.30.0) | Revises checks including HTTP timeouts and slice bounds. The existing local flags and package scope remain in force. |
| Staticcheck | [v0.8.2](https://github.com/dominikh/go-tools/compare/v0.8.1...v0.8.2) | Updates nilness analysis and the intermediate representation. The same packages remain in scope. |

All three upstream license files match their preceding pins. The
[gosec graph](https://github.com/securego/gosec/blob/v2.30.0/go.mod)
introduces two indirect requirements in the analyzer manifests.
[websocket v1.8.15](https://github.com/coder/websocket/blob/v1.8.15/LICENSE.txt)
uses ISC. [go-yaml v0.1.1](https://github.com/pb33f/go-yaml/blob/v0.1.1/LICENSE)
uses Apache-2.0 with [MIT notices for the libyaml port](https://github.com/pb33f/go-yaml/blob/v0.1.1/NOTICE).
Preserve the applicable license and notice files if distributing these tools.
The update does not enable remote AI analysis or change product credentials.

Resolve the three pins together so shared requirements have one selected
version. Verify both module caches and compare the two checksum files.
Run the existing combined checks before merging. For a rollback, restore
both analyzer manifests and their checksum files together and rebuild the
tools. Keep the application modules unchanged.
