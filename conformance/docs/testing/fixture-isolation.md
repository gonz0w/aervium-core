# M1 independent-fixture isolation

Approved scope: Core design PR #4, PRD-M1-006 / IAM-ISOLATION-001.
Tracking: [Conformance #18](https://github.com/gonz0w/aervium-conformance/issues/18).

```sh
make go-build
bin/isolation-probe -server /absolute/path/to/aervium-core/bin/aervium-dev
```

This lab/operator suite starts two live processes with different account numbers,
then a separate pair with the same account number. Both sides deliberately use
the same user/role/session names. The same-account pair has identical ARNs but
independent immutable IDs, keys, tokens, marker secrets and TLS fixtures. The
suite uses the documented operator bootstrap plus public IAM/STS calls from the
existing locked SDK; it imports no Core packages and reads no private store.

Both directions check bootstrap/user/session credentials on the foreign endpoint,
foreign secrets/tokens combined with local keys, foreign key update/delete, and
foreign user/role markers. Authentication failures must be modeled Query errors;
network/TLS failures cannot pass. Each target uses its own explicit CA and
loopback authorities. Own identity, policy and marker controls must succeed.

The [foreign cursor helper](foreign-cursor-isolation-contract.md) also rejects
foreign access-key, user-policy and role-policy markers in both directions for
both account configurations. It uses equal target/policy names, preserves both
fixtures after each rejection, checks successful own continuations and restores
only validated temporary keys and proven-absent policy names. It strengthens the
existing public-state-unchanged cases without changing the 181-case inventory.

Foreign account IDs/role ARNs reject according to the documented developer
contract. With equal account numbers and names, an equal ARN identifies the local
role: the returned immutable role ID must be local. Likewise, trust replacement
with an equal user ARN resolves locally. An ARN string is not proof that two
processes share identity. Unknown policy keys reject without replacing the
existing policy; private in-memory comparisons of public reads verify unchanged
user/role IDs, key metadata, policy documents and trust. Session allocations from
successful positive controls are expected and are not treated as unchanged state.

After acknowledged key revocation, concurrent requests must reject that key while
the other process's original user still authenticates. Delete/recreate checks
require new immutable IDs, stale direct-user trust rejection, local role-session
invalidation and continued validity of the other process's trust/session. New
local credentials and recreated-role trust provide positive recovery controls.
This checks concurrency after acknowledged revocation; it does not claim that a
request ordered before the mutation is unauthorized or replace Core atomicity tests.

The complete report contains 181 distinct fixed IAM-ISOLATION-001 cases and SDK
versions. Secrets, tokens, object IDs, fixture paths, response values and audit
output are never report fields. Explicit CA/static credentials, literal loopback
host allowlists, no proxies/ambient credentials, redirect refusal, one-attempt
SDK calls, bounded readiness/request/run timeouts and owner-only fixtures apply.
Each child stops and its fixture must disappear before the operator-owned root
is removed and the report is published. No AWS calls or CLI execution occur.

For the real-process integration regression:

```sh
AERVIUM_ISOLATION_SERVER=/absolute/path/to/aervium-core/bin/aervium-dev \
  sh tools/go.sh test -race ./internal/probe -run '^TestFixtureIsolation' -count=1
```

Normal unit CI skips this integration without an explicit reviewed Core binary.
Cross-builds include the new executable. The companion Core native runner must
build/run this executable and require its complete redacted report and binary
hash, in addition to the existing 180 SDK/diagnostic and 60 reset cases. Exact
candidate/native evidence belongs in the review PRs; later squash/release SHAs
need fresh acceptance. This closes only the declared independent-fixture slice:
startup/upgrade/rollback, lost-response recovery, CLI dependency/workflows, AWS
reference, extended fuzz and performance remain separate M1 gates. No C1/C2
release compatibility claim is made.
