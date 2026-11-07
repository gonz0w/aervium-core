# M1 process reset operator acceptance

Approved scope: Core design PR #4, PRD-M1-009 / M1-RESET-001.
Tracking: [Conformance #17](https://github.com/gonz0w/aervium-conformance/issues/17).

```sh
make go-build
bin/reset-probe -server /absolute/path/to/aervium-core/bin/aervium-dev
```

This explicitly categorized lab/operator suite launches the reviewed Core binary,
then uses the locked official IAM/STS SDK through its documented protected fixture.
It imports no Core packages and inspects no internal store. Explicit literal
loopback HTTPS authorities, per-process CA trust, static credentials, redirect
refusal, disabled proxies and one-attempt SDK calls apply throughout. No AWS calls
or CLI execution occur. The executable must be an absolute operator-supplied path.

Each of two independent cycles seeds a user, user key and inline policy, an extra
bootstrap policy, a role and role policy, an issued session, and a pagination
marker. Positive controls authenticate bootstrap, user and session credentials.
One cycle sends SIGTERM; the other sends SIGKILL. A replacement process rebinds
both exact listener addresses with a new CA and bootstrap identity. The probe
requires modeled `UnrecognizedClientException` responses for all three old
credential sets while new bootstrap authentication succeeds. Connection failure
or stale-CA rejection cannot satisfy those credential assertions.

Public reads require only the fresh bootstrap user/key/admin policy, no old user
or role, and rejection of the old pagination marker. Graceful shutdown must remove
the fixture. SIGKILL can leave a protected fixture; the operator removes only its
own temporary root after all children have stopped. This cleanup is distinct from
product graceful cleanup. Reports are published after teardown, contain 60 fixed
case booleans plus SDK versions, and retain no credential, token, endpoint, fixture
path, response or audit record. Child stderr is discarded; readiness is bounded
and constrained to the operator-owned directory.

For the integration regression with a reviewed, separately built Core executable:

```sh
AERVIUM_RESET_SERVER=/absolute/path/to/aervium-core/bin/aervium-dev \
  sh tools/go.sh test -race ./internal/probe -run '^TestProcessReset' -count=1
```

Normal unit CI skips the external-process integration when that explicit input is
absent. Cross-builds include the new executable. The companion Core native runner
builds/runs `reset-probe` independently of the existing 180 SDK/diagnostic cases;
its report must record all 60 successful reset cases and the binary hash. A
missing, incomplete or failed reset suite fails the native lane.

This slice covers same-binary graceful and forced restart. Invalid startup
configuration/permissions are covered separately by the
[170-case startup suite](startup-rejection.md). Upgrade/rollback between distinct
recorded binary revisions is covered by the separate
[120-case transition suite](upgrade-rollback.md); exact final-candidate acceptance
remains open in #17. Independent-fixture isolation, lost-response
recovery, CLI, AWS reference, release fuzz and performance remain separate M1
release gates. A local pass or historical native candidate does not accept a
later release revision or close the whole M1-RESET-001 requirement.
