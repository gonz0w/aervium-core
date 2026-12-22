# Developer identity probe

Use the developer server to inspect IAM and STS requests from a local client.
It supports [23 operations](../milestones/M1-compatibility-identity/operation-scope.md)
for one account on loopback. Authorization defaults to deny. Identity and
session state last only until the process exits. This implements steps 1–3
of the M1 design approved in [Core PR #4](https://github.com/gonz0w/aervium-core/pull/4).

## Build and start

For a managed run with automatic cleanup, use the [identity demo](../getting-started.md#run-the-local-identity-demo).
For manual inspection, prepare the [pinned tools](../engineering/development.md)
and run the following commands from the combined repository root on an
approved development host. The second command generates private credentials
and starts two local HTTPS listeners. Keep this terminal open during the probe.

```sh
make go-build
bin/aervium-dev
```

The default account is `000000000001`,
region is `us-east-1`, and two listeners use `127.0.0.1:0`. `-account` accepts a
12-digit account. `-iam-listen` and `-sts-listen` accept literal loopback addresses
and explicit ports. Wildcard addresses and DNS names are rejected.

Stdout emits one JSON object with `account`, `region`, `iam_endpoint`,
`sts_endpoint` and `bundle_path`. It never emits credential values. The process
creates a fresh bootstrap user, access key/secret, public CA and TLS private key.
The TLS private key stays in memory. Its temporary directory has mode 0700;
`credentials.json` and `ca.pem` have mode 0600. The bundle schema version is 1:
account, region, both endpoints, absolute CA file, access key ID, secret access
key, user ID and bootstrap ARN. Treat the bundle as a secret; do not copy it into
source control, ordinary configuration, command arguments or reports.

SIGINT/SIGTERM closes the listeners and removes the owned directory. Each restart
creates new credentials, identity and CA. Core dumps are disabled by the command.
A hard kill or power loss may leave an owner-only temporary directory; remove the
exact stale directory after confirming its process is no longer running. Never
reuse a stale bundle. TLS certificates expire after 24 hours; restart the process
before then. This is a local development fixture, not credential persistence.

The generated server certificate carries an Authority Key Identifier matching
its issued CA's Subject Key Identifier, including when checked by strict X.509
clients. Use the generated `ca.pem` as the explicit trust anchor; hostname and
certificate verification remain required. Restart to obtain a corrected chain
if an older process reports a missing authority key identifier. This corrects
certificate interoperability; it does not extend the API or release acceptance.

## Independent SDK probe

Open a second terminal at the same repository root. Build the independent
client, then pass the absolute `bundle_path` from the running server.
Use the path only. Never paste the contents of the file.

```sh
(cd conformance && sh tools/go.sh build -trimpath -o bin/identity-probe ./cmd/identity-probe)
conformance/bin/identity-probe -roles -bundle /absolute/path/from/startup/credentials.json
```

Expect a successful exit and a JSON report with `"passed": true`. Stop the
server with Ctrl-C in the first terminal. Check that the temporary directory
has disappeared. If the client fails, check that the server is still running
and that both the path and CA belong to this run. Keep TLS verification on.

The probe accepts protected files only. It disables ambient credentials/proxy
configuration, requires the explicit fixture CA, rejects redirects, and permits
only the configured literal HTTPS loopback endpoints. It sends official AWS Go
SDK STS requests and official signer requests, with no Core package imports.
Credentials stay inside the protected bundle and process memory. Output includes
case IDs, pass/fail and endpoint metadata only.

## Operator health and diagnostic acceptance

Both TLS listeners accept an unsigned `GET /health` at their exact configured
host/port, using the fixture CA. This is an operator surface under the approved
M1 observability design. The root IAM/STS Query endpoints retain their signed
request contract. Health rejects bodies, query parameters, encoded aliases,
foreign hosts and non-GET methods; no names, resource lists, IDs, credentials,
policies, certificate paths or bundle locations are returned.

Health JSON schema version 1 reports configured `account`, `region`, `service`,
`ready`, `audit`, aggregate `objects`, and per-listener `counters`. Readiness is
false during shutdown, after a listener failure, or when the last audit write
failed. `audit` starts `unproven`, becomes `accepted` after a complete write, and
becomes `failed` after an error, short write or panic. An accepted later write
restores audit readiness. This describes the latest observed admission, not
durable audit, retention or a guarantee that the next write will succeed.

Object counts cover non-deleted users/roles, stored access keys (including
inactive keys), unexpired role-bound `live_sessions`, and `retained_sessions`
including expired records. Health never sweeps or mutates the store. Thus live
sessions may be zero while retained records still occupy quota; the next
authorized AssumeRole reclaims expired sessions. Reads use the operation lock,
so health can wait for an in-flight operation or audit write. Object/counter
snapshots are separate reads, not a cross-listener transaction.

Counters count completed Query handler calls once, including rejection and
recovered panic; mutation attempt/result audit events do not inflate them.
They exclude health polls, TLS/header-parser rejection before handler entry, and
any claim that a successful response reached the client. Action labels are the
implemented operations plus `unknown`/`unsupported`; unauthenticated or undecoded
requests use `unknown`. Rejections use nine fixed categories: authentication,
authorization, validation, unsupported, conflict, quota, cancellation, capacity,
and internal. `RequestExpired` covers both timestamp expiry and cancellation.
`IncompleteSignature` (malformed, missing or duplicate signature inputs) belongs
to authentication; it does not increment internal failures.
Quota totals count returned LimitExceeded outcomes; audit refusal replaces the
outcome with InternalFailure. Integer counters saturate instead of wrapping.

Latency uses elapsed wall time through handler completion, including audit and
response writes: count, total/max microseconds and disjoint buckets ending at
1,000 / 5,000 / 10,000 / 50,000 / 100,000 / 1,000,000 microseconds; the final
`upper_bound_us: -1` bucket is unbounded. These aggregates are diagnostics, not
the TDD's separate FreeBSD p95/RSS measurement. Health shares the listener's
64-slot pool; saturation returns 503 without entering Query counters/audit.

The [managed demo](../getting-started.md#run-the-local-identity-demo) selects
the full local inventory of 180 cases, including the 161 SDK cases, 17 operator endpoint/workflow
checks and two private runtime audit checks. `-diagnostics` on identity-probe
adds endpoint/workflow checks only; `--diagnostics` on the runner also validates
its bounded private stderr capture after shutdown. It checks known credential
and session-name/token canaries, fixed schema/labels, immutable audit IDs, and
complete per-request attempt/result pairs. Raw audit and secrets are never
published. Wire response/header request-ID correlation remains independently
tested; the capture check does not pair every audit ID to a client response.

Run these checks against a clean ephemeral fixture. The operator workflow adds
one bootstrap key, verifies the two-key quota, creates one role and one session,
then deletes the role/key through public APIs and verifies baseline counts.
Session names are excluded from both audit principal and resource IDs; role
sessions use the immutable role ID. This prevents caller-selected names from
injecting secret values into otherwise redacted audit fields.

## Request and audit contract

Only header HMAC SigV4, root-path GET and UTF-8 form POST are accepted. `Action`
and `Version` must each occur once; POST URL/body parameter mixing is rejected.
STS version is `2011-06-15`, signing region is `us-east-1`, and service is tied to
the listener. Body limit is 1 MiB, header/URI limit 16 KiB and concurrent handler
limit 64 per listener. Clock tolerance is plus/minus 15 minutes. Presigning,
SigV4a, unsigned payloads, other actions and extra operation fields are unsupported.

`GetCallerIdentity` authenticates an active user key or issued role session and
returns its server-resolved account, principal ID and ARN. It has no action-policy
gate. Independent SDK tests exercise real issued token bindings; deterministic
component clocks cover expiry boundaries. Query errors are the current modeled
contract; live AWS wire comparisons remain pending.

Stderr carries structured audit records plus one developer warning. Records
include request ID, service, safe action category, account/principal/target identity IDs, result,
code, phase and elapsed time. They exclude request bodies, authentication headers,
credentials and tokens. Mutations admit an attempt event, apply under the state lock, and admit a result event. If result admission fails, the in-memory change rolls back before the lock is released; read/audit failures also suppress output. Incomplete pairs and process crashes remain unknown audit outcomes, because writes and memory cannot be crash-atomic. Returned InternalFailure never proves durable audit delivery. Stdout/stderr are not durable production audit storage.

## Validation boundary

`make go-quality` checks formatting, module hashes, vet, tests, race, Staticcheck,
govulncheck, focused gosec, bounded parser fuzzing, and FreeBSD amd64/arm64 plus
OpenBSD amd64 cross-builds. The full [combined CI route](../engineering/local-ci.md) includes this gate.
See [historical results](README.md) for the exact candidates and platforms.
Cross-builds establish compilation only. [Release review](https://github.com/gonz0w/aervium-core/issues/120)
retains testing beyond M1 development acceptance.

## Users, rotation and policies

The default `bootstrap` user has one active key and a `bootstrap-admin` inline
policy allowing the 21 implemented IAM actions and STS AssumeRole on `*`. It uses
the same authorization path as every other user. Removing that policy or the last
administrative key can lock out the process; restart resets the developer state.
It has no policy bypass. GetCallerIdentity bypasses action-policy denial while
still revalidating the live signing key under the state lock.

Use the pinned SDK probe's `-iam` workflow as the demonstrated lifecycle example:
create a user/path, create its first key, put a restricted self-read/key-management
policy, exercise that user's credentials, create a second key for rotation,
disable/reactivate/delete the first key, remove policies and remaining keys, then
delete/recreate the user. The runner's finalizer cleans up by public APIs.

A key secret is returned once by CreateAccessKey. ListAccessKeys contains only
metadata; a lost create response still consumes a key slot. List to find the
allocation, delete it with an administrative key, then create a replacement.
Never put returned secrets into ordinary config, command arguments or captured
client debug logs. The probe keeps credentials in memory and emits booleans only.

Defaults: omitted UserName selects the authenticated IAM user on supported fields;
Path defaults to `/`; ListUsers PathPrefix defaults to `/`; MaxItems defaults to
100 (valid range 1–1,000). Names are case-insensitive for user uniqueness and keep
display case. User paths/ARNs and exact policy resources keep case. DeleteUser
requires no remaining keys or inline policies. Missing entities use NoSuchEntity;
duplicate creation EntityAlreadyExists; cleanup conflicts DeleteConflict.

Lists sort deterministically and use opaque HMAC-protected markers bound to the
process/account, action, filter and stable target-user/role ID. A marker cannot be moved
between identities, filters/actions or processes. Concurrent writes can change the next
page; these are not snapshots. Marker size stays within the model's 320-character
limit even for long PathPrefix values.

The local cap is 100 users including bootstrap, two keys per user, ten inline
policies per user and 64 statements per policy. Aggregate user policy size is
2,048 non-whitespace characters, following the
[AWS quota](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html).
Count/statement caps are stricter developer limits; quota rejection is atomic.
Supported policy Version is 2012-10-17, with Allow/Deny, exact declared IAM/STS
actions or `iam:*`/`sts:*`/`*`, and exact same-account IAM user/role resources or
`*`. Explicit deny overrides all allows; otherwise at least one allow is required.
Identity conditions, arbitrary globs, variables, unknown/duplicate keys and other
constructs reject the whole policy without replacing it. GetUserPolicy preserves
the submitted text and returns RFC 3986 URL-encoded JSON inside escaped XML.

Tests cover authorization, quota races, credential-allocation binding, cancellation,
randomness/audit failures, rollback, pagination isolation and secret redaction.
The executable still resets users, keys, policies and markers on every restart.

## Roles, trust and temporary sessions

The `-roles` / `--roles` workflow includes the identity and IAM user/key suites,
then creates a trusted user and role, assumes the role with the official STS SDK,
uses issued credentials through both endpoints, changes live role policies, and
cleans up policies/roles/users through public APIs. `-iam` remains the smaller
user/key workflow; omitting both flags runs the identity/signing probe.

Role names preserve display case and are unique ignoring case. Path defaults to
`/`; Description accepts 0–1,000 Latin-1 characters plus tab/LF/CR, preserving an
explicit empty value. MaxSessionDuration defaults to 3,600 and accepts
3,600–43,200 seconds. Trust and inline role-policy retrieval preserves submitted
text as RFC 3986 encoded JSON. Lists use the same bounded, bound-marker contract.
Remove inline policies before DeleteRole; there are no instance profiles in this
surface. DeleteRole immediately invalidates its local sessions.

Trust uses Version 2012-10-17, Allow/Deny, sts:AssumeRole and Principal/AWS naming
existing same-account users or the configured account root ARN. User ARNs resolve
to immutable IDs at trust-write time: deleting/recreating the user needs an
explicit trust rewrite before that new user can assume the role. Direct user
trust can grant without an identity allow. Root trust also requires an applicable
user identity-policy allow for the role ARN. An applicable explicit identity or
trust deny wins. StringEquals on sts:ExternalId (string or nonempty array) is the
only trust condition; missing/wrong IDs do not match. Unknown/duplicate fields,
wildcards, other accounts, service/federated/session principals, session policies,
MFA, tags, SourceIdentity and role chaining are rejected.

AssumeRole defaults DurationSeconds to 3,600; requests accept 900 through the role
maximum. Each call allocates distinct random ASIA key credentials and a token,
even when session names repeat. The store retains only the token digest, signing
secret, expiry and server-resolved role binding. The verifier requires the correct
signed token and checks expiry; the operation lock rechecks the same allocation,
role and clock. GetCallerIdentity reports role ID plus session name and the STS
assumed-role ARN. Session permissions come from current role policies, so policy
changes apply immediately. Key disable/delete on the source user blocks new
requests/assumptions but leaves previously issued role sessions valid.

Omitted UserName on GetUser or key operations is rejected for role sessions with
ValidationError; provide an explicit user target and grant that target action in
the role policy. Unsupported role chaining uses AccessDenied. Invalid/foreign role
ARNs use ValidationError; valid missing roles use NoSuchEntity. Exact AWS
error/status/order and role-deletion behavior remain reference-gate observations.

Local caps are 100 roles and 1,000 stored sessions. Valid AssumeRole calls reclaim
expired records with a sweep bounded by that session cap before checking quota;
no background timers or unbounded tombstones are used. Expired retained records
produce ExpiredTokenException; after reclamation their keys are unknown and return
UnrecognizedClientException. Neither error permits execution. User/role IDs combine
a process allocation sequence and random bits so delete/recreate never reuses an
ID, including under injected repeated randomness. IDs do not confer authority.
Inline role policies have an aggregate limit of 10,240 non-whitespace characters;
trust policies use the 2,048-character default quota. Ten inline policies and 64
statements remain local limits. See the
[AWS quota reference](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html).

Creation/assumption returns credentials only in its authenticated result. A lost
AssumeRole response can consume a session slot until expiry or role deletion;
there is no invented public session-list/revoke API. Deleting a role invalidates
all its sessions; stop/start also resets the entire fixture. Audit refusal or
randomness/cancellation failure issues no credential; failed result admission
rolls back state under the lock. Ordered audit and memory remain non-durable and
not crash-atomic. Never capture client debug output or token/secret values.

The complete local SDK probe currently passes 161 cases. Expiry/quota/cancellation
and failure boundaries also use deterministic component clocks and injection;
this is C0 developer evidence, not native BSD or live AWS acceptance.
