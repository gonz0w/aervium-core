# Manual M1 CLI and SDK workflows

This operator lab implements TDD T5, M1-CLIENT-001 and M1-CLIENT-002 against the
public Query APIs of a fresh process-local Core fixture. The pinned official
AWS CLI 2.37.7 runs unchanged in the [qualified offline VM](cli-isolation.md).
The official Go SDK helper uses the reviewed root/IAM/STS versions and the
[official static provider](../engineering/go-dependencies.md#manual-client-workflow-static-provider--2026-10-07).
No AWS calls, real AWS credentials or reference resources are used.

Build the exact selected Core and Conformance sources, retaining their signed
commits and binary/source hashes. Prepare the authenticated image/CLI inputs
according to the isolation runbook; the runner performs no downloads.

```sh
sh tools/go.sh build -trimpath -o bin/client-workflow ./cmd/client-workflow
python3 tools/client-workflows.py \
  --image-dir .tools/m1-cli-isolation \
  --artifact-dir .tools/awscli-2.37.7-review \
  --server /absolute/path/to/aervium-core/bin/aervium-dev
```

Before starting the lab, the runner checks the supplied client-workflow binary
with `sh tools/go.sh version -m -json` against `conformance/go.mod`. The check
includes the root, IAM, STS and credentials modules and fails on a mismatch.
Retain the binary and its hash with the evidence so its linked versions can be
checked later with the same command from `conformance/`.

The runner has a 30-minute overall deadline. It first requalifies all synthetic
controls at the current source hashes. Only after those checks pass does it
replace the synthetic servers with a new local fixture on TLS loopback ports
19443/19444 and fixed SSH forwards preserving the signed Host/port. Bootstrap
credentials and CA come only from the owner-only disposable fixture bundle.
Each CLI request uses private bounded SSH stdin, a fresh private home and
explicit reconstructed environment, including the official legacy error format. The operation and exact parameter inventory
is allowlisted; no arbitrary CLI command, flag, file reference, endpoint or
credential input is exposed by the manual runner. Each command retains the
60-second process-group deadline, 1-MiB combined output cap, one attempt and
five-second connect/read deadlines. The SDK uses ordinary verified TLS, a
fixed loopback dial allowlist and official static credentials; no custom
credential provider, clock, authorization skip or modified response is used.
The pinned CLI error normalizer requires its official `aws: [ERROR]:` wrapper
and modeled operation/code; it permits the documented zero-retry annotation
and rejects transport errors or extra retries. Source: the pinned
[error wrapper](https://github.com/aws/aws-cli/blob/fffdb0dc11add582b4451374e03fdd885ca75240/awscli/errorformat.py)
and [error handler](https://github.com/aws/aws-cli/blob/fffdb0dc11add582b4451374e03fdd885ca75240/awscli/errorhandler.py).
Private response IPC may contain newly issued secrets/tokens; it must never be
logged or delivered as evidence. Published results contain booleans and clock
observations only, after cleanup.

For each client, workflow A creates a dedicated user, attaches an exact-resource
read policy, creates a key, proves caller identity and allowed GetUser, and
rejects a CreateUser mutation. It creates a second distinct key/secret,
deactivates the first, validates status and key-list nondisclosure, rejects the
inactive key and proves the new key remains usable. Public cleanup removes all
inline policies, keys and the user; the deleted user/key must be rejected.

Workflow B creates a separate user/key and a role with a read policy. It proves
both direct-user and account-root trust paths, with identity authorization on
the issuer, real AssumeRole credentials, exact returned session identity,
allowed IAM read and denied mutation. Each trust path issues a distinct
900-second session. The two clients share one real expiry wait. Each session
must then fail both GetCallerIdentity and GetUser with
`ExpiredTokenException`; SDK denials also require modeled HTTP 403. Both wall
clock and monotonic elapsed time are recorded and must agree within three
seconds; at least 900 monotonic seconds must actually pass. No later issuance
is performed before expiry observations, preventing an issuance sweep from
changing the retained-session error.

Every workflow is followed by public bootstrap cleanup, including run-owned
names attempted during failed or ambiguous requests. Role policies are removed
before roles, and user policies/keys before users. Cleanup continues across
resources after an individual failure. A final public inventory must contain
only the original bootstrap user/key and no roles. Core, forwards, VM, private
homes and fixture files must be destroyed; cleanup failure prevents a pass.
Abrupt host power loss cannot run finalizers; process-local fixture state ends
with its process, and protected VM directories should be removed before a new
manual run. Do not broaden the CLI's approved isolated-use risk scope.

## Verified local result — 2026-10-07

The [source-bound evidence](client-workflows-evidence-2026-10-07.json) records
**63/63 workflow checks and 28/28 isolation controls passing**, at maintainer-merged
Core `34a0f0635980f5dd1a2b07cf21cf7cf5d189d3fc` and signed Conformance implementation
`47ff9417c30c22e4f806d67f59a6d16df17c14d7`. All four sessions used the real
900-second lifetime; observed monotonic ages ranged from **928.920 to
955.895 seconds**. Identity and IAM reads were rejected with
`ExpiredTokenException` for both clients and both trust paths. Public cleanup,
original-bootstrap-only inventory, fixture/forward shutdown and private VM
removal passed. No actual AWS calls were made.

The evidence pins binaries and exact helper/source/lock-file SHA-256 and Git
blobs. Core's binary VCS metadata names its clean merged revision. The new SDK
binary was built before the implementation commit, so its honest VCS metadata
names baseline `8188b89f5bd4669185a54f061f971fd9f22f7e0b` plus a modified marker;
its qualified source/lock bytes match the signed implementation above. Evidence
and documentation additions do not imply qualification of different code bytes.
The implementation and evidence were maintainer-reviewed and merged in
[Conformance #96](https://github.com/gonz0w/aervium-conformance/pull/96) at
`e60e638f3b4a616c8de5676ae1673e7a31af375f`. This record does not promote a
later release candidate without deliberate source/binary provenance selection.

This is Linux CLI guest/macOS SDK-host workflow evidence. It does not establish
native BSD CLI support, durable state, AWS reference equivalence, performance
acceptance, final native/fuzz qualification or complete M1/C1/C2 acceptance.
The existing 180-case SDK/operator report inventory remains unchanged. This
manual lab is outside automatic CI; foundation regressions run without booting
QEMU or waiting fifteen minutes. The SDK wire regression uses loopback port
19444, so run the manual lab and Go quality suite sequentially on the same host;
the fixture must be stopped before starting required CI.

## Verified clean merged refresh — 2026-10-07

The [new source-bound receipt](client-workflows-final-evidence-2026-10-07.json)
passes all **63 workflow checks and 28 isolation controls** at maintainer-merged
Core `e1513f6c12e1b088d73356e7aba3f33f72770eda` and Conformance
`c14d23e2d969629de3b5ec45d4ec3962af78a013`, including the reviewed native-runner
and readiness-polling fixes. Both binaries were rebuilt with pinned Go 1.27.1;
their VCS metadata identifies these exact commits with `vcs.modified=false`.
Helper, source/lock, artifact and executable hashes are independently verified.
The exact workflow/control inventories match the existing report contracts.

All four 900-second sessions were observed after real expiry. Monotonic ages
were **965.035, 945.706, 929.831 and 929.804 seconds** for CLI user/account and
SDK user/account trust paths respectively. UTC and monotonic elapsed clocks
agree within the approved three-second tolerance. Both identity and IAM reads
return `ExpiredTokenException` for every client/path. Public resource cleanup,
original-bootstrap-only inventory, Core/forward/VM teardown and private-input
removal pass; independent host checks require both fixture listeners closed.
The unchanged overall deadline passes. CLI and SDK versions remain as recorded
above, including the official credentials provider v1.20.6.

This run was sequential, without a concurrent native or fuzz workload. Earlier
failed deadline/preparation attempts remain unqualified; this fresh result does
not convert them into passes. The October 7 precommit-binary record above remains
historical and is not overwritten. The private isolated-use exception from
Conformance #94 still applies, including unresolved CLI advisories and native /
vendored provenance gaps. No AWS calls or measured performance tests ran.

This completes execution of the two local CLI/SDK workflows on the selected
merged pair, pending maintainer evidence review. Full BSD qualification of that
pair is separate and still pending when this receipt is published. Final fuzz /
artifact review, AWS reference, dedicated AMD64 performance and complete
M1/C1/C2 acceptance remain open. Later documentation merges do not inherit exact
binary execution.


## Historical pre-patch local refresh — 2026-10-08

The [verified receipt](client-workflows-evidence-2026-10-08.json) passes 63 exact
workflow cases, 28 isolation controls and all four real 900-second session-expiry
observations at clean merged Core `1f49710422b3110175d718bc8e715fc71719d6bf` /
Conformance `53913a0a03e9a5ce2d03ddc2498097ab9b6f7c07` with Go 1.27.1.
Observed monotonic ages are 1024.090, 986.784, 961.051 and 961.058 seconds.
Both clock correlation and modeled identity/IAM rejection pass. All 432 tracked
source files, fixed case/control inventories, binary/build metadata and public
cleanup are independently verified; the VM, forwards and fixture files are gone.
The launcher exits zero. The unchanged CLI signature/65 native member hashes and
19-entry advisory inventory were rechecked before execution; no new CLI advisory
ID appeared. Its private isolated-use limits remain unchanged.

While this run was in progress, required Core CI reported seven newly published
Go 1.27.1 standard-library findings. The [Go 1.27.2 security update](../engineering/go-1.27.2-security-review.md)
and [Core #65 certificate correction](https://github.com/gonz0w/aervium-core/pull/65)
therefore supersede this pair for personal testing. This successful older workflow
run remains historical; it does not qualify the patched compiler or certificate.
The [separate patched host smoke](M1-patched-host-smoke-2026-10-08.json) passes
180 SDK/operator/audit cases and strict TLS controls, and the
[personal testing guide](maintainer-local-testing.md) uses patched builds after
review and merge. Final patched client/native/fuzz/artifact qualification remains
open. No live AWS call ran; AWS work and native AMD64 performance stay deferred.

## Patched merged local qualification — 2026-10-09

The [independently verified receipt](client-workflows-evidence-2026-10-09.json) passes
all 63 exact workflow cases, 28 isolation controls and four real 900-second
expirations at merged Core `5a92996` / Conformance `d6755fb` with Go 1.27.2.
Both binaries have exact clean VCS metadata. Observed monotonic ages in seconds
are cli/user: 955.073, cli/account: 939.167, sdk/user: 926.640, sdk/account: 926.624. Clock correlation, identity/IAM expiry rejection, original-bootstrap-
only public inventory and complete fixture/forward/private-VM cleanup pass.
Independent host checks find both listeners refused. The unchanged 30-minute
overall deadline passes; native, fuzz and client workloads ran sequentially.

The [combined local readiness record](M1-local-qualification-2026-10-09.md) reconciles
native/fuzz/artifact evidence and the next personal testing gate. The CLI remains
under the existing #94 private isolated-use exception. Historical pre-patch
records remain unchanged. No AWS call, hosted BSD dispatch or measured performance
run occurred. Evidence review, personal testing and M1/C1/C2 release acceptance
remain separate; AWS work and dedicated AMD64 performance stay deferred.
