# Offline CLI isolation qualification

The bounded-use scope was maintainer-approved in
[Conformance #94](https://github.com/gonz0w/aervium-conformance/pull/94), merged
at `2fef5ab01cc7ff0636e018bc2ada8ec532a3289a`. The
[risk review](../engineering/awscli-isolated-use-review.md) retains the official
CLI's urllib3 advisories and incomplete native/vendored version/license
provenance. This operator harness qualifies that private test boundary;
it implements no product API or AWS reference workflow.

## Inputs and invocation

[Image pins](../engineering/cli-vm-artifacts.json) select Ubuntu 24.04 amd64
`release-20260926`. The host runner requires the exact authenticated image,
package manifest, SHA256SUMS/signature and public key. It repeats both Ubuntu
and AWS CLI detached-signature verification with isolated GPG storage and
checks every recorded hash before boot. The Ubuntu signer fingerprint comes
from the [official verification instructions](https://ubuntu.com/docs/public-images/public-images-how-to/verify-image-checksum/).
QEMU 11.1.1 must already be available, together with qemu-img, xorriso,
OpenSSH, OpenSSL and GPG. Actual QEMU executable/version hashes are recorded.

Host downloads are separate from execution. The runner never downloads,
installs host packages, runs the AWS installer or enables guest internet access.
Its expected local input filenames are:

| Directory | Required files |
| --- | --- |
| Image directory | `ubuntu-24.04-server-cloudimg-amd64.img`, `image.manifest`, `SHA256SUMS`, `SHA256SUMS.gpg`, `ubuntu-cloud-key.asc` |
| CLI artifact directory | `awscli-exe-linux-x86_64-2.37.7.zip`, its `.sig`, `awscli-public-key.asc` |

After staging the authenticated inputs in ignored `.tools/`, run manually as
an unprivileged host user:

```sh
python3 tools/cli-vm.py \
  --image-dir .tools/m1-cli-isolation \
  --artifact-dir .tools/awscli-2.37.7-review
```

Only synthetic public fixture credentials are used. The interface accepts
neither real credentials nor arbitrary CLI commands or endpoints. The guest
reads a bounded request containing two test CA certificates through SSH stdin;
no credential is supplied in a process argument. The real, unchanged CLI binary
issues signed GetCallerIdentity requests to two synthetic local TLS servers.
An independent HMAC check validates the published synthetic key **and secret**,
explicit region/service and signed Host/body. Its regression oracle is the
already reviewed Go SDK POST signature, not a self-generated expected signature.

## Enforced boundary

Each invocation creates a private temporary seed and an 8-GiB disk overlay,
two fresh SSH identities and two short-lived test certificates. Nothing mounts
the host home or shares a host filesystem with the guest. Before CLI execution,
the staging CD is root-only and unmounted, apt/snap/fwupd updaters are masked,
and the CLI archive is extracted offline without invoking its installer.
Paths/symlinks and the archive/executable hashes are checked; staged client
files remain root-owned and read-only. The CLI user has no sudo or SSH access.

QEMU runs unprivileged with 2 vCPUs, 2 GiB RAM and one explicitly restricted
user-network backend: `restrict=on,ipv6=off`. A host-loopback management forward
and exactly two SSH remote forwards expose guest `127.0.0.1:19443/19444`.
SSH uses the freshly pinned guest host key, ignores ambient config/agents/proxies,
and disallows agent, X11 and dynamic forwarding. Guest sshd permits remote
listening only on those two loopback ports.

The root-installed nftables rule allows UID 1001 only those two destination
ports and rejects its other IPv4/IPv6 output. Qualification requires a genuine
forbidden loopback listener to remain uncontacted and independent nftables
denial-counter observations. Host-gateway, TCP/UDP DNS, metadata, external and
IPv6 destinations must reject. Linux policy rejection can report permission or
host-unreachable errors; restricted-network off-subnet destinations can report
no route. Connection-refused and timeout results do not qualify. No-route
results alone do not establish firewall enforcement: the verified rules,
counter observations, forbidden-listener rejection and positive allowed TLS
connections are required together.

Each CLI subprocess receives a newly constructed environment with private
empty profile/config files, explicit CA/endpoint/region and static synthetic
credentials. Poisoned incoming AWS profile/key/web-identity/container/proxy
settings must not replace those bindings. IMDS, paging, auto-prompt and ambient
plugins/models are excluded. Wrong-CA requests must reject; a deliberately
served redirect must not reach a real forbidden listener or yield success.

The guest enforces a 60-second independent wall clock and 1-MiB combined output
limit per CLI command, five-second connect/read limits, one attempt and disabled
core dumps. Deadline/output overflow kills the entire process group, including
descendants holding inherited pipes. Preparation/SSH management also use bounded
process groups/output; the aggregate qualification command may take at most
five minutes while its individual CLI commands retain the 60-second cap.
The host enforces a 30-minute overall deadline and a 15-minute boot deadline.
Readiness checks retry nonready SSH exits and individual SSH timeouts while both
deadlines permit. Each check takes at most ten seconds, shortened when the boot
deadline is closer. A stopped VM, exhausted deadline or late readiness result
fails qualification and still triggers private VM/input cleanup. A single slow
check cannot consume a fresh boot budget. These retries apply only to the
credential-free readiness check; CLI requests retain their one-attempt limit.

Cleanup attempts every forward, VM and TLS server even after a failed stage.
All temporary guest/home inputs, keys, certificates, seed/overlay and private
captures disappear before a passing report is emitted. Timeout, malformed/lost
guest reports and interruption have synthetic cleanup regressions; a cleanup
failure cannot produce acceptance. Reports contain fixed booleans and public
source/artifact/environment hashes, never raw CLI output, debug logs or secrets.

## Evidence and remaining work

The [qualification record](cli-isolation-evidence-2026-10-07.json) binds the
local result to exact host/guest helper bytes, the authenticated image and
unchanged CLI archive. The live run covers 28 controls, including positive TLS,
wrong CA, poisoned settings, redirect isolation, inaccessible staging/SSH keys,
command/descendant termination
and private VM teardown. Targeted Python tests additionally cover invalid
limits, combined stderr/stdout overflow, changed signature/Host/date/body,
unverified inputs, unsafe VM paths and failed/malformed/interrupted cleanup.
Those fault regressions use synthetic processes or VM mocks; they do not claim
that every fault was injected into a live QEMU guest.

This is Linux client-boundary evidence. The Core fixture was not started and
no real fixture credentials, IAM mutations or live AWS requests were used.
Public API resource cleanup belongs to the subsequent workflow implementation;
there are no product resources to clean up in this qualification.
The later [CLI/SDK workflow evidence](client-workflows.md#verified-local-result--2026-10-07)
records M1-CLIENT-001/002 with actual session expiry and public cleanup, separately
from this original synthetic-only checkpoint. Final candidate provenance and
field/native/fuzz acceptance remain open. Dedicated AMD64 performance
and AWS reference execution remain deferred. This record establishes no native
BSD CLI support, M1 closure or C1/C2 acceptance.

## Readiness correction verification — 2026-10-07

An earlier combined CLI/SDK retry failed with `TimeoutExpired` before reporting
workflow cases; its receipt did not identify the preparation stage. Inspection
also found that the readiness loop aborted on a single ten-second SSH timeout
even when boot time remained. The bounded retry correction above addresses that
path without extending any deadline or retrying a credential-bearing request.

All 64 Python foundation checks, lint, repository checks and the secret scan pass.
Regressions require timeout/nonready retries followed by success, persistent
timeouts bounded by both deadlines, VM-exit rejection, late-success rejection,
and VM/private-input cleanup after readiness failure. A live offline QEMU
diagnostic passes all 28 current synthetic isolation controls, independently
checked against the existing inventory and source/artifact hashes. The tested
host helper SHA-256 is
`007bf5c65c113d6edc72f36d042f5b6ffffa59e7179424b534d7a4b111afff3f`;
the private sanitized receipt SHA-256 is
`379389ad96b1fab283c9706e28092b65bfa00d74279aad4b3dc9045bc0994390`.
The private VM directory was removed. This diagnostic used the working branch
before commit and ran no Core fixture or real credential workflows. A passing
combined CLI/SDK refresh and full BSD qualification of the reviewed candidate
remain pending; the earlier failed attempts are not accepted evidence.

## Launcher-group retirement source correction

The command runner now observes direct-child exit with `waitid(WNOWAIT)`, sends
its last owned group signal before the sole wait, then checks group execution
read-only within one five-second cleanup reserve. It never signals a numeric
group after the leader wait. Unknown/lost waits deny further signals. Observer
errors or residual execution retain cleanup debt. Work deadlines and output
caps remain unchanged; deadline enforcement is cooperative. Busy regression
fixtures also have their own finite alarm. These source/host tests do not
refresh native CLI qualification. Launcher-group absence excludes detached
sessions; deliberate detached fixtures require separate finite containment.
