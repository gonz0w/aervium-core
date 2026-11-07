# M1 raw signed GET and POST operation coverage

Approved scope: M1-QUERY-001, M1-QUERY-002, M1-ERROR-001 and the related
user/key/role/policy/session families in TDD sections 5, 7 and 17, adopted by
Core #4. [Conformance #97](https://github.com/gonz0w/aervium-conformance/issues/97)
tracks the gap found by the [October 7 readiness review](M1-readiness-review-2026-10-07.md).
This is independent public Query coverage, not an API or dependency expansion.

`internal/probe/raw_transports.go` adds a GET lifecycle and a POST lifecycle to
RunRoles' existing `M1-QUERY-001 / raw-role-get-namespace-and-id` case. That case
now passes only if the original role assertion and both complete lifecycles
pass. Each lifecycle requires **23 distinct operations with paired successful
and rejected calls**, so reaching cleanup cannot accept a partial inventory.
The [approved 23-operation table](M1-operation-traceability.md#all-23-operations)
remains the inventory. Report IDs, names, order, schema and the 180 primary /
788 total native client/operator cases are unchanged.

## Workload and observations

All raw calls use the pinned official SigV4 signer with literal loopback TLS,
explicit CA/region/service/credentials, the actual body/query bytes and the
same method throughout each lifecycle. Raw operation responses are bounded
at 64 KiB, require the independent strict success/error XML guard, and are
then decoded with the standard XML package. No Core types, serializers,
private controller state or SDK operation transport creates raw responses.
Official SDK state/effect observations remain separate.

| Operation group | Raw positive observations in each method |
| --- | --- |
| CreateUser, GetUser, ListUsers, DeleteUser | Complete submitted name/path/ARN/date/ID, read equality, all known members and public absence after deletion; GET uses an XML/URL-sensitive nondefault path, POST omits Path to require / |
| CreateAccessKey, ListAccessKeys, UpdateAccessKey, DeleteAccessKey | Two distinct complete usable key/secret results, explicit and omitted user targets, complete ordered metadata without secret disclosure, Inactive status plus authentication rejection, explicit-target raw reactivation, surviving metadata and revoked-key authentication rejection |
| PutUserPolicy, GetUserPolicy, ListUserPolicies, DeleteUserPolicy | Exact submitted names/text after URL decoding, complete policy-name pages and surviving policy after deletion; public final removal gives an empty raw list |
| CreateRole, GetRole, ListRoles, DeleteRole | Complete role fields/trust; explicit escaped path/Description/7200 duration in GET and omitted / / Description / 3600 defaults in POST; complete known pages, public deletion and held-session invalidation |
| UpdateAssumeRolePolicy | Exact replacement trust preserved in public read; account-root plus conditional ExternalId issuance requires the user's identity allow |
| PutRolePolicy, GetRolePolicy, ListRolePolicies, DeleteRolePolicy | Complete submitted names/text, ordered pages and surviving policy after deletion; public final removal gives an empty raw list; actual issued-session GetRole verifies permission |
| AssumeRole, GetCallerIdentity | Complete credential/identity/expiry/zero packed-size fields, actual session token forwarded, known role-ID/session/account relationships; explicit 900-second GET duration and omitted 3600-second POST default |

Each of the five list families uses MaxItems=1 and forwards every opaque Marker
unchanged. Complete known SDK members, correct first/next/final truncation and
marker states must match. Walk length is bounded by the previously observed
membership (at most 100), never by a server-provided continuation loop. Default
page-size omission returns the complete known target collection; unmatched
prefixes give empty user/role pages, and final public deletions give empty key
and policy collections. This does not infer default capacity from small lists
or replace the separate boundary, foreign-cursor and live-mutation helpers.

Every paired rejection retains otherwise-valid inputs and adds one unsupported
field, requiring ValidationError/400. The no-input GetCallerIdentity instead
uses the retained key/token with a deliberately wrong signing secret, requiring
SignatureDoesNotMatch/403. Both require complete error/type/status/namespace and
request-ID correlation; transport errors cannot satisfy rejection. Before/after
SDK snapshots include all known users/roles, complete key metadata and exact
inline policy names/text, rejecting truncation or excess membership. The actual
signer's caller identity must also survive. Hidden rejected-session allocation
remains the independently categorized Core #53 component observation.

## Ownership, bounds and cleanup

Each method proposes one user and one role below the random run prefix and
proves both absent before any attempted write or registration for cleanup.
Methods run sequentially: at most one added user, one added role, two keys, two
policies per identity and one session coexist. Keys and temporary policies are
owned only below those exact names. Credential values, raw signed URLs and
responses remain in memory and never enter reports or diagnostic messages.

A fresh 20-second cleanup context runs after success, rejection, malformed/lost
responses or cancellation. It independently attempts role policy/deletion and
user policy/key/deletion work, then verifies absence and the complete original
SDK inventory. Unknown key allocations are reconciled through the owned user's
bounded public key list; metadata must identify that user and a valid-shaped
ID/date before deletion. Only the two proposed policy names can be removed.
An unknown policy, invalid metadata, failed deletion/read, residual fixture or
changed baseline prevents acceptance. Outer operator process teardown remains
the final boundary after irreconcilable responses; no unknown cleanup name is
learned from a server response. Sessions end when their owned role is deleted.

## Regressions and execution

`raw_transports_test.go` independently checks all 23 decoded shapes, corrupt
namespaces/request IDs/extra fields and legal metadata ordering. Scripted
transports enforce GET/POST parameter source, endpoint/Host, exact fields/token
and independent HMAC signatures, rejecting tampered body/secret/service.
Negative-control regressions reject wrong code/status/header, changed complete
state or caller identity and transport failures. Bounded page tests reject wrong
members, repeated/unexpected markers and traversal failures. Failure/cleanup
regressions cover lost, canceled and corrupt creation responses, preexisting
names, deletion failures, unknown policies and corrupt key metadata; all owned
cleanup attempts continue with a fresh context.

```sh
sh tools/go.sh test -race ./internal/probe -run '^TestRawTransport' -count=1
sh tools/go-checks.sh
sh tools/go.sh build -trimpath -o bin/identity-probe ./cmd/identity-probe
python3 tools/run-local-probe.py --roles --diagnostics --server /absolute/reviewed/aervium-dev
```

## Verified local result — 2026-10-07

The [source-bound receipt](raw-query-transport-evidence-2026-10-07.json) records
all **180 SDK/operator/audit cases passing**, including both complete raw method
lifecycles, at reviewed Core `34a0f0635980f5dd1a2b07cf21cf7cf5d189d3fc` and signed
Conformance implementation `db0f44d21f18880fa1d16db271e10a88c6ba2f29`. Both
executables were built from clean sources with Go 1.27.1 on Darwin arm64; their
VCS revisions and modified=false flags match those commits. The receipt pins
binary/build-info hashes, exact source SHA-256/Git blobs and the ordered report
inventory. It publishes only fixed case IDs/names/booleans after public cleanup,
successful process shutdown, fixture removal and private audit checks.

The passing named case enforces 23 distinct paired operations in each method;
those assertions remain inside one existing report case, as explicitly recorded
in the receipt. Evidence/documentation commits do not relabel the qualified
implementation binary or extend results to a different final candidate.

The new shared helper receives the conservative full Go CI profile. Focused
regressions are used during development; one required full Go checkpoint follows
publication. Native BSD and ten-minute-per-target fuzz runs remain deliberate
final-candidate work. This coverage supplies local T4 developer observations,
not normalized AWS behavior, final M1 acceptance or a C1/C2 release claim.
AWS reference and dedicated AMD64 performance remain deferred.
