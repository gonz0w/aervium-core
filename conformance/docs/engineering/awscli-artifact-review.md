# AWS CLI artifact preflight — 2026-10-03

Owner: @gonz0w. Approved client candidate: AWS CLI 2.37.7, from Core's
[M1 TDD](https://github.com/gonz0w/bsdcloud-core/blob/main/docs/milestones/M1-compatibility-identity/TDD.md).
Original October 3 status: **review incomplete; CLI workflows unexecuted**. This record is
static inspection evidence and does not adopt an installer, approve a security
exception or claim CLI compatibility. Core/SDK dependencies are unchanged.

The October 7 [isolated-use proposal](awscli-isolated-use-review.md) refreshes
advisories/latest-tag evidence, inventories all 65 ELF members and traces the
actual transport prerequisites. It proposes a disposable QEMU client boundary
with mandatory control qualification. The maintainer approved that bounded
scope in [Conformance #94](https://github.com/gonz0w/bsdcloud-conformance/pull/94).
The [synthetic qualification](../testing/cli-isolation.md) records subsequent
Linux guest execution; the two real fixture workflows remain pending. The
original October 3 evidence below retains its historical scope.

## Verified artifact

The official versioned Linux x86_64 ZIP was downloaded to ignored `.tools/`.
Its detached signature verified against the AWS CLI Team public fingerprint
`FB5DB77FD5C118B80511ADA8A6310ACC4672475C`, retrieved from the
[official installation instructions](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html).
The [past-release instructions](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-version.html)
define versioned installer URLs. No installer, embedded executable or CLI
command was run, and no AWS request was made.

| Input | SHA-256 / reference |
| --- | --- |
| Installer | `https://awscli.amazonaws.com/awscli-exe-linux-x86_64-2.37.7.zip` |
| Installer SHA-256 | `7fccf7854f9f02ad81d6fc28e01098bdf48c72d1aa931eeb36784b8893e0ae14` |
| Pinned CLI source | `fffdb0dc11add582b4451374e03fdd885ca75240` |
| Bundled `THIRD_PARTY_LICENSES` SHA-256 | `85fce11752b3b8364fb549cdb585657296043c3896251e7809095b2f58d584cd` |

The [machine-readable review](awscli-artifact-review.json) also records signature,
public-key, executable and source-file hashes, source Git blob IDs, the complete
19-entry upstream portable-exe Python/build lock and package license metadata.
Each source file was fetched at the pinned commit and verified against its Git
blob ID. The ZIP signature authenticates the retrieved artifact; it does not
prove that the upstream lock is a complete installed-binary SBOM.

## Dependency and vulnerability findings

The upstream portable-exe lock includes urllib3 **2.6.3**. A public OSV batch
query on 2026-10-03 returned these five distinct upstream advisories for that
version; PYSEC entries in the JSON are aliases, not five additional issues.
The other 18 exact Python/build lock entries returned no findings in that query.
This does not assess native shared libraries or unversioned vendored code.

| Upstream advisory | Subject | Fixed urllib3 version |
| --- | --- | --- |
| [GHSA-8988-9cw3-xx77](https://github.com/urllib3/urllib3/security/advisories/GHSA-8988-9cw3-xx77) | HTTPS proxy TLS configuration | 2.8.0 |
| [GHSA-gh4c-6fx4-qh6g](https://github.com/urllib3/urllib3/security/advisories/GHSA-gh4c-6fx4-qh6g) | Chunked Deflate streaming loop | 2.8.0 |
| [GHSA-mf9v-mfxr-j63j](https://github.com/urllib3/urllib3/security/advisories/GHSA-mf9v-mfxr-j63j) | Streaming decompression bounds | 2.7.0 |
| [GHSA-qccp-gfcp-xxvc](https://github.com/urllib3/urllib3/security/advisories/GHSA-qccp-gfcp-xxvc) | Proxied redirects and sensitive headers | 2.7.0 |
| [GHSA-vxq7-64xx-v4gw](https://github.com/urllib3/urllib3/security/advisories/GHSA-vxq7-64xx-v4gw) | Unbounded chunk-size line | 2.8.0 |

These are version-based findings. Reachability in the proposed loopback-only,
no-proxy, no-redirect IAM/STS workflow has not been established. They are neither
a claim of exploitation nor a completed mitigation review. At review time,
official CLI 2.37.9 source commit
[`72c21cc2b831ae9bb118381b8a7937e8e7355ba2`](https://github.com/aws/aws-cli/blob/72c21cc2b831ae9bb118381b8a7937e8e7355ba2/pyproject.toml)
still caps urllib3 at 2.6.3. Merely choosing that newer CLI version does not
demonstrate a fixed dependency graph; the approved pin has not been changed.

## License and inventory limits

AWS CLI source declares Apache-2.0. The portable lock includes permissive
Python packages, mixed Docutils declarations, PyInstaller's GPL exception and
mixed build-hook declarations. The JSON preserves upstream package metadata
and links instead of asserting that one license covers the entire distribution.
The bundled license inventory's version labels are stale: for example, its
prompt-toolkit label says 2.0.10 while the artifact's package metadata and source
lock say 3.0.51. Treat those notices as license material, not version provenance.

The artifact contains a Python 3.14 shared library and native libraries for
compression, FFI, readline/terminal support, UUIDs, SQLite and AWS CRT/YAML.
Their filenames are recorded, but exact native patch versions and complete
vendored/native license coverage remain unresolved. No distribution or BSD
native CLI support claim is made. The selected installer is a Linux test client,
kept separate from the standard-library Core executable and BSD SDK lane.

## Before harness execution

Complete the native/vendored inventory and license review, and select a suitable
official artifact or document and review the isolated-use reachability and
mitigations. Record resulting pins and any approved client-version change before
execution. A source rebuild or modified installer is a different client artifact
and requires its own provenance review; silently replacing bundled urllib3 does
not validate the untouched official installer.

The future harness still needs explicit loopback endpoints/CA/static credentials,
ambient credential/profile/proxy exclusion, restricted network egress, bounded
process/output/time handling and private credential/audit cleanup. The native
SDK pass does not substitute for M1-CLIENT-001/002 CLI evidence. Live AWS reference
execution remains a separate manually authorized gate.
