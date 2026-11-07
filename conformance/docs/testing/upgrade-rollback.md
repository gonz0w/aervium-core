# M1 distinct-revision upgrade and rollback

Approved scope: Core design PR #4, PRD-M1-009 / M1-RESET-001.
Tracking: [Conformance #17](https://github.com/gonz0w/aervium-conformance/issues/17).

```sh
make go-build
bin/upgrade-probe -server /absolute/path/to/current/aervium-dev \
  -previous-server /absolute/path/to/previous/aervium-dev
```

Both inputs must be reviewed absolute regular executable paths. The operator
hashes each binary with a 128 MiB read limit and rejects identical contents,
including a copied executable under another name. It owns a fresh protected
root, uses public IAM/STS clients and the documented bootstrap fixture, and
imports no Core packages or private identity state. Explicit loopback TLS/CA,
static credentials, no proxies/discovery/redirects, one-attempt SDK calls and
bounded startup/request/process/run deadlines apply. No AWS calls, AWS CLI
execution or new dependencies.

The 120 fixed assertions exercise four independent transitions: previous to
current and current to previous, each after SIGTERM and SIGKILL. They reuse the
same public reset assertions as the separate 60-case same-binary suite. Seed a
user/key/inline policy, extra bootstrap policy, role/role policy, session and
marker; verify bootstrap, user and session controls before stopping the source
binary. Start the other binary on both exact authorities with a fresh CA. The
new bootstrap must authenticate; all three old credential sets must receive
modeled UnrecognizedClientException under the new CA. Public reads require only
fresh bootstrap user/key/admin policy, no old users/roles and a rejected old
marker. Connection failures or stale-CA rejection cannot satisfy those checks.

Graceful shutdown must remove each fixture. SIGKILL residue stays private until
the owning operator removes its root after all children stop. Reports publish
only after finalizers, with SDK versions and case booleans; paths, endpoints,
credentials, tokens, raw responses and audit data are excluded. Rollback resets
state; it does not restore identities or perform a durable migration.

```sh
AERVIUM_PREVIOUS_SERVER=/absolute/path/to/previous/aervium-dev \
AERVIUM_UPGRADE_SERVER=/absolute/path/to/current/aervium-dev \
  sh tools/go.sh test -race ./internal/probe -run '^TestUpgrade' -count=1
```

Ordinary unit CI skips external-process integration without both explicit
binaries. Cross-builds include the executable. Native acceptance requires three
clean exact source candidates: current Core, earlier Core and Conformance. The
workflow's previous_core_sha defaults to the approved role/session revision
358c34b09c76031344c9ce579897ef0bab9cfef7 (Core PR #11). It supports all 23 scoped
APIs and differs in actual product source from the current diagnostics-enabled
binary; this is not a version-label-only difference. That default is a developer
test baseline, not a released supported upgrade matrix. Other candidates must
be separately reviewed and selected explicitly.

Both Core revisions must use the same reviewed go.mod/go.sum, Go version and Go
archive pins. Missing/mismatched pins or equal product source reject; a changed
dependency/toolchain requires separate review. The current verified tool wrapper
runs module verification, vet and native component tests for the earlier source,
plus FreeBSD race tests, then builds both with VCS metadata disabled. Older
bootstrap/build scripts are not executed. Every tracked source hash is verified
before tests; source transfer excludes Git metadata, credentials and caches.
Record both Core SHAs, earlier module digest, component/race outcomes, both
product binary hashes, operator executable hash, SDK lock and combined source
manifest. Equal binary hashes or incomplete/duplicate/failed 120-case reports
close the gate.

The native suite keeps this report separate from 180 SDK/diagnostic, 60 reset,
181 isolation, 77 recovery and 170 startup cases (788 total). Exact final-candidate
refresh, CLI review/workflows, bounded AWS reference, release fuzz and measured
performance remain open before M1/C1/C2 acceptance. No persisted-state,
rolling-upgrade or mixed-version service claim is made.
