# M1 research manifest

Status: source and client follow-up captured on 2026-10-01 after M0 exit.
Research supports a [restricted design proposal](../../milestones/M1-compatibility-identity/README.md).
Runtime interoperability remains unproven. No service design is approved yet.

## Scope

Compatibility spine and an explicitly scoped IAM/STS subset: SigV4, principal
and policy evaluation, temporary credentials, identifiers, error mapping,
idempotency, and reusable protocol handling. Research must determine the exact
operations and compatibility targets before the PRD/EDD/TDD are drafted.

## Source references at milestone entry

| Artifact | Version / commit | Evidence |
|---|---|---|
| AWS Smithy/API models | `a0767ac42e279dfc8b311564c33436f8abfd3031` | [Official source](https://github.com/aws/api-models-aws/tree/a0767ac42e279dfc8b311564c33436f8abfd3031), Apache-2.0; IAM/STS blob IDs and raw SHA256 recorded |
| AWS CLI | `2.37.7`, `fffdb0dc11add582b4451374e03fdd885ca75240` | [Source snapshot](https://github.com/aws/aws-cli/tree/fffdb0dc11add582b4451374e03fdd885ca75240); executable digest pending |
| AWS SDK for Go v2 | `release-2026-09-30`, `55377d1abe8000067ce1f8c8dd25752ef89f49ea` | [Aggregate release](https://github.com/aws/aws-sdk-go-v2/releases/tag/release-2026-09-30); IAM v1.64.1, STS v1.51.1, root v1.47.1, Smithy v1.28.1; selected [module checksums verified](module-checksums.json) |
| Terraform AWS Provider | `v6.67.0`, `e449e05eb24b58213c3c4b2bd07d22b0ca9be443` | [Official release](https://github.com/hashicorp/terraform-provider-aws/releases/tag/v6.67.0); acceptance behavior pending |
| Terraform CLI | `v1.16.4`, `6ee8af215a535cfca08bf729ff1017d4221d6667` | [Official release](https://github.com/hashicorp/terraform/releases/tag/v1.16.4); executable digest pending |
| FreeBSD | 15.1-RELEASE candidate | [Security support table](https://www.freebsd.org/security/): release 2026-06-16, expected EoL 2027-03-31; patch level/advisories pending |
| OpenBSD | 7.9 candidate | [Release](https://www.openbsd.org/79.html): 2026-05-19; installed errata/patch level pending |
| Go toolchain | go1.27.1 candidate | [Official metadata](https://go.dev/dl/?mode=json); published source and selected BSD/macOS/Linux archive digests recorded; not installed |
| Candidate dependencies | None adopted | Purpose, license, native support, owner |

M0 VM smoke pins are test infrastructure choices, not frozen M1 production OS
decisions. Capture dates and primary-source links with every adopted reference.

[artifacts.json](artifacts.json) retains complete source commit IDs, IAM/STS
model hashes, SDK changelog hashes, and published Go archive metadata. The model
bytes were retrieved through the GitHub Git blob API and checked against their
Git blob IDs. Go archive hashes are publisher metadata; no archives were fetched
or executed. Clients have not been run against AWS or BSD Cloud.

The aggregate SDK release tag is not a Go module version. Selected individual
module tags/checksums are now verified; the complete transitive lock still must
be reviewed before harness execution. Upstream versions and published operation
counts do not promise that BSD Cloud supports those operations.

See [initial findings](findings.md), [client/policy/native follow-up](client-findings.md),
and [hashed client source inventory](client-source-artifacts.json). This is the
source portion of the research pass required by the
[research process](../../process/research-process.md).
