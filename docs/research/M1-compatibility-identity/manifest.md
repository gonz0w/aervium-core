# M1 research manifest

Status: prepared; research starts after M0 exits. No service design is approved.

## Scope

Compatibility spine and an explicitly scoped IAM/STS subset: SigV4, principal
and policy evaluation, temporary credentials, identifiers, error mapping,
idempotency, and reusable protocol handling. Research must determine the exact
operations and compatibility targets before the PRD/EDD/TDD are drafted.

## References to pin at milestone entry

| Artifact | Version / commit | Evidence |
|---|---|---|
| AWS Smithy/API models | Pending research | Primary model repository and license |
| AWS CLI | Pending research | Official release and executable digest |
| AWS SDK for Go | Pending research | Official release and module checksums |
| Terraform AWS Provider | Pending research | Official release and acceptance behavior |
| FreeBSD | Pending research refresh | Official supported releases |
| OpenBSD | Pending research refresh | Official supported releases |
| Go toolchain | Pending research refresh | Supported release and BSD target matrix |
| Candidate dependencies | None adopted | Purpose, license, native support, owner |

M0 VM smoke pins are test infrastructure choices, not frozen M1 production OS
decisions. Capture dates and primary-source links with every adopted reference.
