# M1 identity probe implementation matrix

Status: developer snapshot, 2026-10-01. Approved scope: Core PR #4. This is step 1,
with C0 implementation evidence only; no released C1/C2 compatibility claim.

| Surface | Implemented behavior | Evidence / remaining work |
| --- | --- | --- |
| STS GetCallerIdentity, 2011-06-15 | Signed root GET/form POST; bootstrap user account/UserId/Arn; Query XML namespace and correlated request ID | Unit/component tests; official Go SDK root v1.47.1 / STS v1.51.1 local TLS probe |
| Header SigV4 | Host/date/body/scope verification, active account-bound credential lookup; token/expiry checks for synthetic test sessions | Six independently generated SDK vectors; tamper/clock/duplicate-header tests; parser fuzzing |
| IAM routing, 2010-05-08 | Separate TLS listener and IAM signing scope; all IAM actions return InvalidAction | Signed independent probe; no IAM operation acceptance |
| AssumeRole | InvalidAction | Role/trust/session issuance follows in step 3 |
| Users, access keys, inline policies, roles | Not implemented | Step 2/3 under approved 23-operation design |
| Bootstrap / audit / bounds | Per-process owner-only fixture; CA trust, cleanup/reset; redacted fail-closed audit; 1 MiB body, 16 KiB header/URI, 64 handlers/listener | Lifecycle, concurrent audit, failure-injection and saturation tests |
| BSD targets | FreeBSD amd64/arm64 and OpenBSD amd64 compile | Patched native runtime evidence pending |
| Client/release gates | Official SDK local identity and negative probes | AWS CLI, bounded AWS reference approval/run, full lifecycle, native BSD and measured performance pending |

Errors are explicitly modeled developer behavior; exact AWS error/status
observations remain open in the TDD. Temporary session tests do not imply an
implemented AssumeRole operation. Terraform C3 and production/C4 stay deferred.
See the [runbook](../testing/developer-identity-probe.md) for reproducible local use.
