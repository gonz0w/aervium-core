# Developer identity probe

This implements steps 1 and 2 of the M1 design approved in Core PR #4. It is a
single-account, loopback-only, ephemeral development process. It has ephemeral user/key/inline-policy state and deny-first authorization. Role creation, session issuance, durable storage and production deployment follow later.

## Build and start

From the Core repository:

```sh
make tools go-tools
make check lint test secrets go-quality
make go-build
bin/bsdcloud-dev
```

Go 1.27.1 downloads into ignored `.tools/` from reviewed archive hashes. The
executable uses only the Go standard library. Default account is `000000000001`,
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

## Independent SDK probe

Build the companion Conformance repository with `make go-tools go-build`. While
Core runs, execute from Conformance, replacing only the bundle path:

```sh
bin/identity-probe -iam -bundle /absolute/path/from/startup/credentials.json
```

The probe accepts protected files only. It disables ambient credentials/proxy
configuration, requires the explicit fixture CA, rejects redirects, and permits
only the configured literal HTTPS loopback endpoints. It sends official AWS Go
SDK STS requests and official signer requests, with no Core package imports.
Credentials stay inside the protected bundle and process memory. Output includes
case IDs, pass/fail and endpoint metadata only.

For an automated operator run, from Conformance:

```sh
python3 tools/run-local-probe.py --iam --server /absolute/path/to/bsdcloud-core/bin/bsdcloud-dev
```

The runner starts Core, runs the probe, stops Core and verifies fixture cleanup.
This is an explicitly categorized local operator test. It never calls AWS.

## Request and audit contract

Only header HMAC SigV4, root-path GET and UTF-8 form POST are accepted. `Action`
and `Version` must each occur once; POST URL/body parameter mixing is rejected.
STS version is `2011-06-15`, signing region is `us-east-1`, and service is tied to
the listener. Body limit is 1 MiB, header/URI limit 16 KiB and concurrent handler
limit 64 per listener. Clock tolerance is plus/minus 15 minutes. Presigning,
SigV4a, unsigned payloads, other actions and extra operation fields are unsupported.

`GetCallerIdentity` authenticates an active user key and returns the
server-resolved account, user ID and ARN. It has no action-policy gate. Tests
cover token binding/expiry with synthetic temporary credentials; this executable
does not issue sessions. Query error codes are our current modeled contract;
live AWS wire comparisons remain pending.

Stderr carries structured audit records plus one developer warning. Records
include request ID, service, safe action category, account/principal/target-user IDs, result,
code, phase and elapsed time. They exclude request bodies, authentication headers,
credentials and tokens. Mutations admit an attempt event, apply under the state lock, and admit a result event. If result admission fails, the in-memory change rolls back before the lock is released; read/audit failures also suppress output. Incomplete pairs and process crashes remain unknown audit outcomes, because writes and memory cannot be crash-atomic. Returned InternalFailure never proves durable audit delivery. Stdout/stderr are not durable production audit storage.

## Validation boundary

`make go-quality` checks formatting, module hashes, vet, tests, race, Staticcheck,
govulncheck, focused gosec, bounded parser fuzzing, and FreeBSD amd64/arm64 plus
OpenBSD amd64 cross-builds. Required `repo-hygiene` includes this gate in CI.
Tests and the independent SDK identity/IAM probe pass on the macOS arm64 developer
host. Cross-builds are not native runtime evidence. Patched native BSD, AWS CLI,
live reference, performance and full IAM/STS workflows remain M1 release gates.

## Users, rotation and policies

The default `bootstrap` user has one active key and a `bootstrap-admin` inline
policy allowing exactly the 12 currently implemented IAM actions on `*`. It uses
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
process/account, action, filter and stable target-user ID. A marker cannot be moved
between users, filters/actions or processes. Concurrent writes can change the next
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
