# M1 identity probe implementation matrix

Status: developer snapshot, 2026-10-01. Approved scope: Core PR #4. This implements steps 1 and 2,
with C0 implementation evidence only; no released C1/C2 compatibility claim.

| Surface | Implemented behavior | Evidence / remaining work |
| --- | --- | --- |
| STS GetCallerIdentity, 2011-06-15 | Signed root GET/form POST; active user account/UserId/Arn, including policy-denial exception; Query XML namespace and correlated request ID | Unit/component tests; official Go SDK root v1.47.1 / IAM v1.64.1 / STS v1.51.1 local TLS probe |
| Header SigV4 | Host/date/body/scope verification, active account-bound credential lookup; token/expiry checks for synthetic test sessions | Six independently generated SDK vectors; tamper/clock/duplicate-header tests; parser fuzzing |
| IAM routing, 2010-05-08 | Separate TLS listener/signing scope and 12 user/key/inline-policy operations | Official IAM SDK lifecycle and raw Query/XML checks |
| AssumeRole | InvalidAction | Role/trust/session issuance follows in step 3 |
| CreateUser / GetUser / ListUsers / DeleteUser | Modeled fields/defaults, display case, account uniqueness, sorted filtered paging, stable IDs and cleanup conflicts | SDK positive/negative cases; ID recreation, bounds and rollback tests |
| CreateAccessKey / ListAccessKeys / UpdateAccessKey / DeleteAccessKey | Default caller, secret once, metadata-only lists, two-key cap, activation/deletion and rotation | SDK/Query positive/negative cases; raw non-disclosure, quota races and allocation/revocation binding |
| PutUserPolicy / GetUserPolicy / ListUserPolicies / DeleteUserPolicy | Strict supported grammar, deny dominance, preserved encoded text, quota and paging | SDK positive/negative cases; malformed replacement/rollback and policy/marker fuzzing |
| Roles and trust | Not implemented | Step 3 under approved 23-operation design |
| Bootstrap / audit / bounds | Per-process owner-only fixture; CA trust, cleanup/reset; redacted fail-closed audit; 1 MiB body, 16 KiB header/URI, 64 handlers/listener; 100 users, two keys/user, ten policies/user, 64 statements/policy | Lifecycle, concurrent audit, failure-injection and saturation tests |
| BSD targets | FreeBSD amd64/arm64 and OpenBSD amd64 compile | Patched native runtime evidence pending |
| Client/release gates | Official SDK local identity/user/key/policy lifecycle and negative probes | AWS CLI, bounded AWS reference approval/run, role/trust/session lifecycle, native BSD and measured performance pending |

Errors are explicitly modeled developer behavior; exact AWS error/status
observations remain open in the TDD. Temporary session tests do not imply an
implemented AssumeRole operation. Terraform C3 and production/C4 stay deferred.
See the [runbook](../testing/developer-identity-probe.md) for reproducible local use.

All implemented operations remain a C0 developer snapshot. Health/counter, patched native BSD, CLI, live reference and performance release evidence remains pending.
