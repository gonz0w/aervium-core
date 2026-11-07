# M1 performance operator harness

Approved scope: Core PR #4, PRD-M1-010 / M1-PERF-001, TDD section 12.
Tracking: [Core #19](https://github.com/gonz0w/aervium-core/issues/19).

This bounded lab/operator harness starts one explicitly supplied reviewed Core
executable and uses the locked official IAM/STS SDK through its documented
protected fixture. It imports no Core code and reads no private store. Literal
loopback HTTPS, explicit CA trust, static credentials, no proxy or redirects and
one-attempt SDK requests apply. No AWS calls, CLI execution or provisioning.

## Workload and acceptance

The fresh process contains its bootstrap user. The harness creates 99 synthetic
users through IAM, yielding **100 stored IAM user identities**, one bootstrap
key, no roles or sessions. The bootstrap caller reads those 100 users; this is
not a 100-credential or role/session workload. Public operator controls verify
the full state counts and accepted audit status.

Each of **32 independent SDK clients** warms both IAM and STS connections with
32 alternating reads (1,024 warmup requests total). A barrier starts 32 sequential
client loops for exactly **10,000 measured requests**, 5,000 `GetCallerIdentity`
and 5,000 `GetUser`, with per-client alternation and reads across all 100 users.
There are no retries. Latencies cover SDK signing, TLS transport and response
decoding/identity validation; request scheduling and queue wait are not included.
This is a closed-loop concurrency workload, not an arrival-rate benchmark.
Failed or unexecuted requests cannot disappear from error accounting. The
nearest-rank p50/p95/p99 include all measured samples, with zero errors required.
Public counters must confirm exactly 5,000 successful requests per listener.

Core and the probe use `GOMAXPROCS=2`. Audit is enabled against a private regular
file, including normal JSON serialization and file writes. A 64-MiB bound fails
the run. After shutdown the harness checks bootstrap credential/name redaction,
strict audit schema, unique request IDs, complete mutation attempt/result pairs
and read results for all **11,123** setup/warmup/measured requests. No fsync per
request is added; the final audit sync occurs after measurement. This measures
the developer process's existing file-write audit behavior, not durable audit.

The observer samples Core RSS through BSD base `ps` at a nominal 50-ms interval
through seeding, warmup and measurement. It also records the owned child's
whole-process peak from `wait` resource usage after shutdown. The acceptance
peak is the larger value, so brief peaks cannot be hidden by sampling.
[FreeBSD getrusage](https://man.freebsd.org/cgi/man.cgi?query=getrusage&sektion=2)
defines that peak in KiB; Darwin smoke runs convert its byte units to KiB.
Sampler and load-generator overhead remain on the same VM and are included in
the recorded environment; RSS covers the server process, not combined VM memory.

Release mode requires native **FreeBSD 15.1 amd64** at kernel/userland patch
level p4 or newer (the reviewed native baseline), pinned Go 1.27.1,
**2 CPUs / a declared 2,048-MiB VM**, observed memory within 5% of 2 GiB (reserved
pages can reduce `hw.physmem`) and an explicit controlled-load declaration.
The budget requires **p95 strictly below 50 ms and peak RSS strictly below
128 MiB**, with correct responses, audit/counter controls and process/fixture
cleanup. A miss records failure; thresholds are not relaxed. `release_accepted`
describes this performance budget only, never whole-M1 or C1/C2 acceptance.

## Build and functional smoke

```sh
make go-build
bin/performance-probe -smoke -server /absolute/reviewed/aervium-dev
```

Smoke mode executes the same full workload and assertions on a developer host,
but always sets `release_accepted: false`; its timings are not acceptance
evidence. The external integration regression additionally runs with:

```sh
AERVIUM_PERFORMANCE_SERVER=/absolute/reviewed/aervium-dev \
  sh tools/go.sh test -race ./internal/probe -run '^TestPerformancePublicIntegration$' -count=1
```

Ordinary unit CI explicitly skips that external-process case unless configured.
Formatting, race/static/security checks and BSD cross-builds include the new
executable. Existing native SDK/operator execution and its separate reports stay
independent; the shared 4-GiB CI guest cannot close this performance gate.

## Recorded run on the measurement VM

The maintainer supplies a patched, otherwise quiet dedicated FreeBSD VM with
2 CPUs and 2 GiB, records its configured resources and controls competing load.
The declaration is an operator assertion, not automatic proof of host isolation.
Confirm available security updates are applied; the p4 minimum is not a claim
that p4 will remain the latest patch level.
Use a stable environment/operator identifier without addresses or private data:

```json
{
  "schema_version": 1,
  "environment_id": "m1-freebsd-01",
  "operator": "gonz0w",
  "vm_vcpus": 2,
  "vm_memory_mib": 2048,
  "dedicated_vm": true,
  "competing_load_controlled": true
}
```

Prepare clean exact reviewed Core and Conformance checkouts and their pinned
toolchains (`make go-toolchain`). Using the VM's Python test tool:

```sh
python3 tools/run-performance.py \
  --core-root /absolute/aervium-core \
  --core-sha FULL_REVIEWED_CORE_SHA \
  --conformance-sha FULL_REVIEWED_CONFORMANCE_SHA \
  --environment-record /absolute/environment.json \
  --output /tmp/m1-performance-unique-run
```

The output directory must be new; existing evidence is never overwritten or
cleaned. The runner requires clean tracked source, hashes every tracked regular
file against its committed Git blob (including files marked assume-unchanged),
retrieves the official pinned Go archive, verifies all files in both
installed distributions, verifies module caches and builds both binaries with
VCS metadata disabled. It checks source, toolchain, binary and module hashes
again after execution. Build/retrieval costs are outside the measured workload.
The subprocess environment excludes ambient credentials/profiles/proxies; only
fixed tool/module retrieval is permitted. The workload has a ten-minute context
and the runner a bounded outer deadline/output size. Cleanup touches only the
invocation's owned temporary subtree after its processes are stopped.

For recorded developer smoke, add `--smoke` and omit the environment declaration
and SHA flags (exact clean SHAs are still recorded). This never upgrades its
result to release evidence.

`report.json` and `source-manifest.json` preserve exact commits/file digests,
toolchain/archive/binary/module pins, native kernel/userland patch levels,
resource declaration, parameters, numeric latency/RSS samples, error counts and
fixed case booleans. Failed safe aggregates are retained separately when the
complete acceptance validator rejects them. Private build output, credentials,
responses, readiness paths and audit records are not published; the private work
directory is removed after teardown. Review and commit only the sanitized
aggregate records, not the entire output tree.
Manifest digests use SHA-256 over sorted compact JSON; the complete tracked-file
manifest is retained so its candidate/file binding can be independently checked.

The harness and a functional smoke pass do not claim the measured FreeBSD budget.
Review the exact measurement candidates and record the dedicated environment/run
before marking Core #19 accepted. Final candidate refresh, traceability, CLI and
bounded separately authorized AWS reference gates remain separate.

## Runner ownership source correction

`invoke_probe` uses the same retained-leader retirement as the offline CLI
runner. Normal leader exit no longer skips descendant termination when output
is redirected to regular files. Final signaling precedes the sole wait; bounded
read-only polling follows it, with no positive post-wait signal. Failure receipts
retain primary error class and cleanup debt without raw tool output, and retain
private work on uncertain cleanup. This is launcher-group scope only; detached
absence needs independent containment. No native performance run or release
acceptance is implied by these source corrections.
