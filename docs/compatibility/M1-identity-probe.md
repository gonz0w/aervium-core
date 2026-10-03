# M1 identity probe implementation matrix

Status: developer snapshot, 2026-10-03. Approved scope: Core PR #4. This implements steps 1–3,
with C0 implementation evidence only; no released C1/C2 compatibility claim.

| Surface | Implemented behavior | Evidence / remaining work |
| --- | --- | --- |
| STS GetCallerIdentity, 2011-06-15 | Signed root GET/form POST; active user or role-session account/UserId/Arn, including policy-denial exception; Query XML namespace and correlated request ID | Unit/component tests; official Go SDK root v1.47.1 / IAM v1.64.1 / STS v1.51.1 local TLS probe |
| Header SigV4 | Host/date/body/scope verification, active account-bound credential lookup; issued-session token/expiry and allocation/role binding checks | Six independently generated SDK vectors; tamper/clock/duplicate-header tests; parser fuzzing |
| IAM routing, 2010-05-08 | Separate TLS listener/signing scope and 21 user/key/role/trust/inline-policy operations | Official IAM SDK lifecycle and raw Query/XML checks |
| AssumeRole | Direct-user/root-delegated trust, ExternalId, identity/trust deny, duration limits, distinct token-bound credentials, current role policies, no chaining | Independent SDK issuance/identity/token/revocation/role deletion cases; clock/expiry/quota/rollback component tests |
| CreateUser / GetUser / ListUsers / DeleteUser | Modeled fields/defaults, display case, account uniqueness, sorted filtered paging, stable IDs and cleanup conflicts | SDK positive/negative cases; ID recreation, bounds and rollback tests |
| CreateAccessKey / ListAccessKeys / UpdateAccessKey / DeleteAccessKey | Default caller, secret once, metadata-only lists, two-key cap, activation/deletion and rotation | SDK/Query positive/negative cases; raw non-disclosure, quota races and allocation/revocation binding |
| PutUserPolicy / GetUserPolicy / ListUserPolicies / DeleteUserPolicy | Strict supported grammar, deny dominance, preserved encoded text, quota and paging | SDK positive/negative cases; malformed replacement/rollback and policy/marker fuzzing |
| CreateRole / GetRole / ListRoles / DeleteRole | Modeled role fields/defaults, case-preserved names, stable IDs, sorted filtered paging and policy cleanup conflicts; delete invalidates local sessions | SDK positive/negative cases, encoded trust retrieval, ID recreation, bounds/copy/rollback tests |
| UpdateAssumeRolePolicy | Strict trust grammar, immutable user-ID bindings, root delegation and only StringEquals ExternalId | SDK replacement/deny/ExternalId/deleted-user cases; malformed preservation and trust-parser fuzzing |
| PutRolePolicy / GetRolePolicy / ListRolePolicies / DeleteRolePolicy | Encoded text preservation, exact resources, deny precedence, aggregate quota and bound pagination | Independent SDK operation cases; quota/rollback/live session authorization components |
| Bootstrap / audit / bounds | Per-process owner-only fixture; CA trust, cleanup/reset; redacted fail-closed audit; 1 MiB body, 16 KiB header/URI, 64 handlers/listener; 100 users and roles each, two keys/user, ten policies/identity, 64 statements/policy, 1,000 sessions | Lifecycle, concurrent audit, failure-injection and saturation tests |
| Operator health / counters | Unsigned exact-host TLS GET `/health` on both loopback listeners; readiness and last audit admission status; aggregate state counts and fixed action/rejection/latency buckets; shared 64-slot handler bound | M1-AUDIT-001 components and independent operator probe; expiry counts, audit failure/recovery, snapshot isolation, saturation and redaction regressions; 180 combined local cases |
| BSD targets | Patched FreeBSD 15.1 amd64 and OpenBSD 7.9 amd64 execute Core and SDK/operator suites; FreeBSD arm64 cross-builds | [Reviewed merged-candidate native evidence](../testing/M1-native-evidence-2026-10-03.md): 165 Core + 30 Conformance test outcomes and all 180 SDK/operator cases per OS; FreeBSD race passed, OpenBSD race unsupported |
| Process reset operator checks | Companion Conformance probe runs 60 public SDK/process assertions across SIGTERM and SIGKILL restart on the same TLS authorities | Updated native evidence runner requires a separate redacted reset report and binary hash; final-candidate execution pending; complete reset acceptance stays open in [Conformance #17](https://github.com/gonz0w/bsdcloud-conformance/issues/17) |
| Independent-fixture isolation | Companion probe runs 181 public SDK/operator assertions with different-account and same-account processes, bidirectional substitutions, revocation and immutable-ID recreation | Paired native runner requires a distinct sanitized report and executable hash; final-candidate native acceptance pending in [Conformance #18](https://github.com/gonz0w/bsdcloud-conformance/issues/18) |
| Lost-response recovery | Companion probe runs 77 public SDK/operator assertions for signed truncated requests, withheld committed responses, public reconciliation and lost-key metadata/quota/non-redisclosure/deletion/rotation | Paired native runner requires a distinct sanitized report and binary hash; final-candidate native acceptance pending in [Conformance #19](https://github.com/gonz0w/bsdcloud-conformance/issues/19); broader concurrent/audit atomicity remains component evidence |
| Invalid startup and fixture permissions | Companion unprivileged probe runs 170 assertions across twelve invalid configuration/temp-path/permission scenarios; bounded rejection, no readiness/fixture residue, post-exit port refusal and same-port SDK positive controls | Paired native runner drops root, verifies copied executable hashes and requires the exact separate sanitized report; final-candidate acceptance pending in [Conformance #17](https://github.com/gonz0w/bsdcloud-conformance/issues/17) |
| Upgrade and rollback | Companion probe runs 120 public SDK/process assertions in both directions after SIGTERM and SIGKILL across different reviewed product binaries | Paired native lane verifies both exact source trees, matching dependency/toolchain pins, earlier component/race outcomes and both executable hashes; final-candidate acceptance pending in [Conformance #17](https://github.com/gonz0w/bsdcloud-conformance/issues/17); no persisted-state migration or rolling upgrade claim |
| Client/release gates | Official SDK local and native BSD identity/user/key/policy/role/session lifecycle and negative probes | AWS CLI, bounded AWS reference approval/run, complete reset/isolation/failure scenarios, ten-minute release fuzz and measured performance pending |

Errors are explicitly modeled developer behavior; exact AWS error/status
observations remain open in the TDD. Issued-session expiry/reclamation and local role invalidation differences are recorded in the runbook. Terraform C3 and production/C4 stay deferred.
See the [runbook](../testing/developer-identity-probe.md) for reproducible local use.

All implemented operations remain a C0 developer snapshot. Health/counter and
audit-redaction evidence now includes the exact merged candidates on patched
native BSD. The [evidence record](../testing/M1-native-evidence-2026-10-03.md)
does not extend that claim to this documentation commit or future revisions.
CLI, live reference, complete reset/isolation/failure, release fuzz and
performance gates remain open before released C1/C2 claims.
