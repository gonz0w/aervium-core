# M1 successful session result checks

Approved scope: [Core M1 operation contract](https://github.com/gonz0w/aervium-core/blob/b44e3d25957920fe781fcf20777f82e8a5a86694/docs/milestones/M1-compatibility-identity/operation-scope.md)
and TDD STS-TRUST-001, STS-SESSION-001 and M1-QUERY-001. The primary role
workflow checks all eight original successful AssumeRole calls through the
pinned official SDK. The [role boundary helper](role-input-boundary-contract.md)
adds a ninth successful call at the global 43200-second maximum, authenticated
identity and post-role-deletion rejection checks. Case IDs, names, order and
report schema are unchanged; the new helper owns two sequential temporary role
allocations and one temporary session. Operator/performance workflows are separate.

## Decoded value contract

Each result must contain Credentials and AssumedRoleUser. Credentials have a
20-character developer AccessKeyId, 40-character SecretAccessKey and a token of
at least 40 characters. Expiration is nonzero UTC and matches the requested
duration, or the approved 3600-second default when DurationSeconds is omitted.
AssumedRoleId equals the independently known RoleId plus the submitted session
name; Arn equals the configured account's STS assumed-role ARN with the known
role name and submitted session name. The IAM role's path does not appear in
the assumed-role ARN. PackedPolicySize must be present and zero, while decoded
SessionTokenSize, SessionTokenUtilization and SourceIdentity must be absent.

The wrapper records client time immediately before and after the existing SDK
call. Expiration must fall inclusively between `floor(start, one second) +
duration` and `finish + duration`. Flooring the lower bound admits the approved
whole-second wire serialization without the previous blanket one-minute
tolerance. The local loopback process and client use the same host clock; this
does not establish a clock-skew contract for remote AWS or distributed hosts.
Invalid/missing intervals and durations outside 900–43200 reject. Role-specific
duration admission remains a separate assertion (the original main role maximum
is 7200; the temporary boundary role maximum is 43200).

| Existing case | Issuance context |
| --- | --- |
| `direct-user-trust-without-identity-allow`, `modeled-session-credentials` | Same initial call, direct user trust and omitted duration |
| `repeated-name-distinct-credentials` | Second default-duration call with the same session name; key ID, secret and token must each differ from the first issuance |
| `valid-duration` (900), `valid-duration` (7200) | Explicit minimum and configured role maximum; complete fields and lifetime in each result |
| `root-trust-with-identity-allow` | Root-delegated trust with the user's explicit identity allow |
| `matching-external-id-allowed` | Latest conditional trust and matching submitted ExternalId |
| `failed-trust-replacement-preserved` | Conditional trust still permits a complete issuance after malformed replacement rejects |
| `explicit-rebound-trust-works` | Recreated user receives a complete issuance only after explicit trust rebinding to its new immutable identity |

The original flow has nine existing report entries for eight SDK calls, including the two
parameterized `valid-duration` entries and the initial result's two checks.
Expectations derive from prior public role creation, the configured account and
submitted inputs. The new boundary helper is additionally conjoined into the existing
`modeled-session-credentials` case: global-maximum issuance fields, usable
GetCallerIdentity and post-deletion authentication rejection must all pass.
No Core import or store introspection is used. Generated values remain in memory;
reports publish booleans.

## Independent layers and regression

The [success-envelope guard](query-success-contract.md) still checks complete
wire shape, listener namespace, status and correlated request ID before SDK
decoding. The session predicate adds requested-value relationships which that
shape validator cannot establish. Existing issued-session GetCallerIdentity,
token substitution, live policy changes and revocation cases remain independent
public-effect assertions. A well-formed response alone does not prove usable
credentials, expiry enforcement, quota/rollback behavior or concurrent atomicity.

`session_fields_test.go` uses independent synthetic SDK objects to reject missing
credentials/identity/fields, short or long key/secret fields, short token, zero or
non-UTC expiration, lifetime outside either call boundary, foreign account,
wrong role/session identity and unsupported optional fields. Positive tests
exercise minimum/default/configured/global duration values and exact time
boundaries. Repeated-issuance tests separately reject reuse of each credential
field and incomplete objects. No synthetic credentials or response body are
included in assertion failures.

```sh
sh tools/go.sh test -race ./internal/probe -run '^(TestSessionFieldRegressions|TestDistinctSessionCredentials)$' -count=1
make go-build
python3 tools/run-local-probe.py --roles --diagnostics --server /absolute/reviewed/aervium-dev
```

The complete combined workload remains 180 cases. Public cleanup, process
shutdown, protected fixture removal and private audit verification must pass.
Separate ordinary/race reset (60), isolation (181) and recovery (77) inputs,
repository quality and bounded fuzz/BSD builds remain required local checks.

These are developer expectations. Normalized AWS observations, further input
combinations, final-candidate native/operator execution, eleven-target extended
fuzz, CLI/dependency/workflow and artifact acceptance remain open. Immutable
historical evidence is unchanged. Dedicated amd64 performance stays deferred;
M1 and released C1/C2 acceptance remain open.
