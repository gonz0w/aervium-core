# Developer identity probe

This implements step 1 of the M1 design approved in Core PR #4. It is a
single-account, loopback-only, ephemeral development process. It has no durable
storage, IAM management, role creation, policy evaluator or production deployment.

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
bin/identity-probe -bundle /absolute/path/from/startup/credentials.json
```

The probe accepts protected files only. It disables ambient credentials/proxy
configuration, requires the explicit fixture CA, rejects redirects, and permits
only the configured literal HTTPS loopback endpoints. It sends official AWS Go
SDK STS requests and official signer requests, with no Core package imports.
Credentials stay inside the protected bundle and process memory. Output includes
case IDs, pass/fail and endpoint metadata only.

For an automated operator run, from Conformance:

```sh
python3 tools/run-local-probe.py --server /absolute/path/to/bsdcloud-core/bin/bsdcloud-dev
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

`GetCallerIdentity` authenticates the active bootstrap key and returns the
server-resolved account, user ID and ARN. It has no action-policy gate. Tests
cover token binding/expiry with synthetic temporary credentials; this executable
does not issue sessions. Query error codes are our current modeled contract;
live AWS wire comparisons remain pending.

Stderr carries structured audit records plus one developer warning. Records
include request ID, service, safe action category, account/principal ID, result,
code and elapsed time. They exclude request bodies, authentication headers,
credentials and tokens. Audit write failure suppresses identity output and
returns InternalFailure. Stdout/stderr are not durable production audit storage.

## Validation boundary

`make go-quality` checks formatting, module hashes, vet, tests, race, Staticcheck,
govulncheck, focused gosec, bounded parser fuzzing, and FreeBSD amd64/arm64 plus
OpenBSD amd64 cross-builds. Required `repo-hygiene` includes this gate in CI.
Tests and the 10-case independent SDK probe pass on the macOS arm64 developer
host. Cross-builds are not native runtime evidence. Patched native BSD, AWS CLI,
live reference, performance and full IAM/STS workflows remain M1 release gates.
