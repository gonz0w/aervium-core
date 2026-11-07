# AWS CLI isolated-use proposal — 2026-10-07

Owner: @gonz0w. Follow-up to [artifact preflight](awscli-artifact-review.md),
[Conformance #15](https://github.com/gonz0w/bsdcloud-conformance/issues/15) and
[#21](https://github.com/gonz0w/bsdcloud-conformance/issues/21).
Status: **bounded scope maintainer-approved in
[Conformance #94](https://github.com/gonz0w/bsdcloud-conformance/pull/94);
source-bound [workflow execution](../testing/client-workflows.md#verified-local-result--2026-10-07)
now passes locally, with maintainer review pending**. The subsequent
[offline qualification](../testing/cli-isolation.md) records synthetic client
execution and retains the distinction from real fixture workflows.
The [machine-readable evidence](awscli-isolated-use-review.json) records exact
artifact/source hashes, refreshed advisory results and static native inventory.
This proposal's original static review executed/imported no installer, CLI
executable or embedded module. Subsequent qualification executes only the
unchanged Linux client in the approved isolated guest.

## Decision and boundary

Propose retaining the approved official AWS CLI **2.37.7 Linux x86_64** artifact
for the two local M1 client workflows in a disposable, resource-bounded QEMU VM.
Maintainer approval accepts the explicitly unresolved inventory and advisory
risks only within that boundary. Execution additionally requires the controls
below to be implemented and qualified. Conformance #15 was closed by the
maintainer-merged qualification in [#95](https://github.com/gonz0w/bsdcloud-conformance/pull/95);
#21 remains open through maintainer review of the actual workflow evidence.

This proposal permits private test use only. It does not approve a general host
installation, redistribution, live AWS use or a different installer/platform.
It changes neither Core runtime dependencies nor the approved client version.
Any artifact replacement, source rebuild, bundled dependency modification or
expanded network/use scope requires a new recorded review. Recheck advisories
before execution; new findings require assessment before proceeding.

The latest upstream tag checked on October 7 is
[2.37.10](https://github.com/aws/aws-cli/tree/819fae80e541afd140d087ed9019065c1198a300).
Its [portable lock](https://github.com/aws/aws-cli/blob/819fae80e541afd140d087ed9019065c1198a300/requirements/download-deps/portable-exe-lock.txt)
and `pyproject.toml` are byte-identical to the reviewed 2.37.7 inputs. The lock
still pins urllib3 2.6.3 and leaves setuptools unpinned. No newer official
installer was downloaded or demonstrated to fix these findings.

## Reachability assessment

The October 7 OSV query covers the same 19 exact Python/build lock entries:
urllib3 retains five distinct advisories plus their PYSEC aliases; the other
18 entries return no findings. This is a scoped query, not a clean-bill-of-health
statement for the distribution.

Pinned transport evidence is
[URLLib3Session.send](https://github.com/aws/aws-cli/blob/fffdb0dc11add582b4451374e03fdd885ca75240/awscli/botocore/httpsession.py),
[AWSResponse.content](https://github.com/aws/aws-cli/blob/fffdb0dc11add582b4451374e03fdd885ca75240/awscli/botocore/awsrequest.py),
and the endpoint/proxy/credential code and IAM/STS models hashed in the JSON.
The seven source blob IDs match the pinned upstream Git tree. Static
disassembly of the signed artifact's transport agrees on `Retry(False)`,
`preload_content=False`, `decode_content=False` and `raw.stream()` consumption.
This confirms inspected code paths, not complete reproducible build provenance.

| Advisory | Prerequisite and assessment for this scope | Required boundary / residual risk |
| --- | --- | --- |
| [GHSA-8988-9cw3-xx77](https://github.com/urllib3/urllib3/security/advisories/GHSA-8988-9cw3-xx77) | HTTPS proxy configuration is required. No proxy is supplied in the fresh fixture environment. | Empty profile/config files, proxy-variable exclusion and enforced endpoint-only networking must prevent proxy use. The artifact remains affected for other configurations. |
| [GHSA-qccp-gfcp-xxvc](https://github.com/urllib3/urllib3/security/advisories/GHSA-qccp-gfcp-xxvc) | Requires the affected proxied cross-origin redirect flow. Inspected transport disables urllib3 retry/redirect following with `Retry(False)`. | Exclude proxies and deny other destinations. A malicious redirect test must demonstrate no second-origin connection; do not assume every CLI service handler disables redirection. |
| [GHSA-gh4c-6fx4-qh6g](https://github.com/urllib3/urllib3/security/advisories/GHSA-gh4c-6fx4-qh6g) | Chunked Deflate streaming with content decoding enabled is required. Inspected transport sets decoding false. | No harness/plugin may enable decoding or replace the official transport. Retain process and VM limits even for locally served XML. |
| [GHSA-mf9v-mfxr-j63j](https://github.com/urllib3/urllib3/security/advisories/GHSA-mf9v-mfxr-j63j) | Affected streaming decompression/drain paths require decoding. Inspected transport disables it. | The same decoding restriction applies; this assessment does not cover other CLI commands or plugins. |
| [GHSA-vxq7-64xx-v4gw](https://github.com/urllib3/urllib3/security/advisories/GHSA-vxq7-64xx-v4gw) | Malformed chunk-size lines from an untrusted server affect streaming reads. IAM/STS models have no streaming output shapes, but `AWSResponse.content` still calls `raw.stream()`. | Treat this as retained exposure, not unreachable. Restrict responses to the reviewed Core fixture over verified TLS and enforce independent wall-clock and VM memory limits. Core's XML writer applies no compression; Go HTTP framing can still use chunked transfer. |

An allowlist and CA bind this test to a locally controlled fixture; they do not
fix urllib3. A compromised allowed server or an unassessed bundled component
could still cause client failure. Failures stop the run, retain only redacted
outcomes, and destroy the guest and fixture.

## Static inventory and license limits

All 7,590 non-directory ZIP members were read as data. The JSON inventories
**all 65 ELF members** by path, byte length and SHA-256, including executables,
Python extensions and shared libraries. The executable's PyInstaller archive
contains a 1,251-module PYZ inventory. Inspection uses ZIP/struct/zlib/marshal
decoding and disassembly; it never imports or executes the decoded code objects.
Module constants confirm CLI 2.37.7, urllib3 2.6.3, awscrt 0.37.0 and ruamel.yaml
0.19.1. The exact setuptools version remains unresolved because its version
module performs a metadata lookup with an unknown-version fallback.

Native printable strings suggest Python 3.14.6, XZ 5.2.2, zlib 1.2.7, SQLite
3.53.4 and YAML 0.1.7. These are identification leads, not verified patch/build
versions or native vulnerability clearance. Statically linked CRT crypto and
other vendored components, setuptools vendored modules and remaining native
versions lack complete provenance. The JSON retains those uncertainties rather
than interpreting the Python lock or filenames as an installed-binary SBOM.

Retain the official artifact and its `THIRD_PARTY_LICENSES` unchanged. Existing
source/PyPI license observations remain in the original preflight. Notice labels
for Python, setuptools, OpenSSL and prompt-toolkit are stale and cannot establish
versions. Complete native/vendored license coverage remains unresolved. The
proposed private test boundary does not establish redistribution compliance;
packaging this client with BSD Cloud requires a separate complete license review.

## Mandatory execution controls and qualification

The subsequent implementation must record evidence for these controls before
using the CLI with any fixture credentials. Environment variables alone do not
satisfy network isolation. Qualification uses synthetic inputs, retains no raw
credential/debug output and must fail closed if a control cannot be established.

1. Verify the exact ZIP/signature/key/executable hashes from the preflight again.
   Pin and authenticate the disposable Linux image and record QEMU/guest/kernel
   identities. Stage the untouched client while offline; do not run its installer
   on the maintainer host. No automatic updater, package fetch, shared host home,
   agent forwarding, host filesystem mount, SMB or TFTP export is allowed.
2. Run QEMU unprivileged with 2 vCPUs and at most 2 GiB RAM. Use an ephemeral
   private disk overlay and no alternate network device/backend. QEMU's
   [user networking](https://www.qemu.org/docs/master/system/invocation.html)
   with `restrict=on,ipv6=off` blocks guest routing to the host/outside except
   explicitly configured forwards. Permit only a host-loopback SSH management
   forward. Two fixed SSH remote forwards bind guest **127.0.0.1** to the two
   reviewed Core IAM/STS listeners. Disable agent/X11/dynamic forwarding and
   check the pinned guest host key and exact forwarding configuration.
3. Run CLI as a dedicated nonroot guest user. Enforce a guest firewall allowlist
   for that user's two loopback TCP endpoint ports, including IPv6 denial;
   management traffic uses a distinct user. Require positive CA-verified fixture
   connections and negative attempts to an unrelated loopback listener, the
   host gateway, DNS, metadata and an external address to reject before credential
   use. Record fixed booleans, not destination response bodies. Also test a
   synthetic redirect toward a forbidden listener and observe no connection.
4. Construct a fresh environment with explicit literal HTTPS endpoint, region,
   CA and static credentials for every call. Use private empty home/config/shared
   credential files; exclude inherited AWS/profile/container/SSO/web-identity and
   upper/lowercase proxy variables. Disable IMDS, paging, auto-prompt and plugins.
   Exercise poisoned ambient settings during qualification and prove they cannot
   replace the intended endpoint, CA or credential binding. Never use unsigned
   requests, custom providers or TLS verification bypasses to make a case pass.
5. Enforce independent per-command wall-clock limits (at most 60 seconds),
   connect/read timeouts (at most 5 seconds each), one attempt, a 1 MiB combined
   output cap and a 30-minute overall run deadline. Disable core dumps. Kill the
   command process group on deadline/output overflow and destroy the VM on a
   stuck cleanup; test these limits with synthetic failing processes. A socket
   read timeout alone does not stop a decompressor CPU loop.
6. Hold CLI JSON and secrets/tokens only in private bounded memory/files. Report
   command/version/artifact/candidate hashes, case outcomes and normalized field
   relationships. Suppress raw stderr/debug/history/audit captures. Use fresh
   bounded public API cleanup even after failed commands; require the expected
   baseline, then stop Core, revoke the fixture by process teardown and remove
   all private guest/host inputs, outputs, forwards and overlays. Qualify cleanup
   on normal completion, denial, timeout, malformed output and interruption.

Record control qualification separately from the workflow report. If any
network, credential, resource or cleanup control fails, do not issue fixture
commands or report the client gate as passed. The QEMU VM supplies client
correctness evidence only; dedicated AMD64 performance remains deferred.

## Workflow and acceptance evidence still required

M1-CLIENT-001 must cover PRD workflow A: user/policy/key creation, identity,
allowed reads, denied mutation, rotation/deactivation and cleanup.
M1-CLIENT-002 must cover workflow B: role policy and user/account trust,
AssumeRole, returned token identity/allowed IAM read, denied action, expiry and
policy/role cleanup. The real CLI must send these public requests; SDK/component
evidence cannot replace them. Record the actual expiry observation and its clock
boundary without introducing a client authorization bypass or new product API.

Use exact maintainer-reviewed Core/Conformance revisions and artifact hashes.
Keep the supported Linux CLI-host topology distinct from native BSD SDK/operator
evidence. This proposal produces no workflow pass, final native/fuzz checkpoint,
AWS reference result, performance acceptance, M1 closure or C1/C2 claim.
