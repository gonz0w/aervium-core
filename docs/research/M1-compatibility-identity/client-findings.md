# M1 client, policy and native-platform follow-up

Date: 2026-10-01. Status: source evidence for a proposed design.
No official client or BSD Cloud product has been executed for this research.

## Source and module provenance

The [source inventory](client-source-artifacts.json) records 22 official
CLI/SDK/provider files, source commit, Git blob ID and raw SHA256. Retrieved
bytes were checked against the Git blob IDs. Files remain outside the repository;
these records allow exact re-fetch without vendoring upstream implementation.

SDK IAM v1.64.1 and STS v1.51.1 require root v1.47.1 and Smithy v1.28.1. The
[module records](module-checksums.json) retain zip/go.mod sums and origin commits
verified by Go's module downloader using `sum.golang.org`, with isolated temporary
caches and the existing local toolchain. Modules were downloaded for provenance;
no client/source was executed. Individual module tags originate at a different
commit from the aggregate release snapshot. Use module versions/checksums for
the harness; do not use an aggregate release tag as a go.mod dependency.

These four direct-module records are not a full conformance dependency lock.
Transitive modules, executable installers and vulnerability review remain
implementation prerequisites for running the harness. AWS models/SDK/CLI source
licenses are Apache-2.0; the inspected Terraform provider license is MPL-2.0.
No provider/SDK implementation is incorporated into the proposed server runtime.

## Client behavior in pinned source

Go SDK IAM and STS endpoint code expose BaseEndpoint and service-specific config
resolution. Their model-based endpoint logic includes signing properties,
custom-endpoint and FIPS/dual-stack branches. Separate endpoint and region
configuration should be explicit in fixtures. Source branches do not prove the
headers emitted by every CLI/provider configuration.
[IAM endpoints](https://github.com/aws/aws-sdk-go-v2/blob/55377d1abe8000067ce1f8c8dd25752ef89f49ea/service/iam/endpoints.go),
[STS endpoints](https://github.com/aws/aws-sdk-go-v2/blob/55377d1abe8000067ce1f8c8dd25752ef89f49ea/service/sts/endpoints.go).

The SDK signer provides an independent implementation for canonicalization
vectors. Its STS serializers emit operation Action/Version and Query fields.
Use independent signer output and decoded client responses in tests instead of
having the server calculate its own expected signatures.
[Signer](https://github.com/aws/aws-sdk-go-v2/blob/55377d1abe8000067ce1f8c8dd25752ef89f49ea/aws/signer/v4/v4.go),
[STS serializers](https://github.com/aws/aws-sdk-go-v2/blob/55377d1abe8000067ce1f8c8dd25752ef89f49ea/service/sts/serializers.go).

AWS CLI documents explicit endpoint configuration and precedence. The harness
should use `--endpoint-url`, explicit region/CA and isolated credentials so an
ambient profile cannot route a candidate test to AWS. Binary digest and actual
request behavior still need verification.
[CLI endpoint documentation](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-endpoints.html).

## Terraform scope implication

The pinned provider offers custom endpoints on a best-effort basis; its own
guide states integration testing is against default AWS endpoints. Configuration
includes credential/account-ID probes and optional skip controls. Skipping them
is not evidence of compatible authentication.
[Custom endpoints](https://github.com/hashicorp/terraform-provider-aws/blob/e449e05eb24b58213c3c4b2bd07d22b0ca9be443/website/docs/guides/custom-service-endpoints.html.markdown),
[connection configuration](https://github.com/hashicorp/terraform-provider-aws/blob/e449e05eb24b58213c3c4b2bd07d22b0ca9be443/internal/conns/config.go).

The role resource reads inline and attached policies, and deletion first checks
instance profiles. Updates can invoke role-description/duration/boundary calls
beyond UpdateAssumeRolePolicy. User updates and tag middleware also need their
own contract investigation. Supporting CreateRole/GetRole/DeleteRole alone
would therefore be insufficient for Terraform role acceptance.
[Role resource](https://github.com/hashicorp/terraform-provider-aws/blob/e449e05eb24b58213c3c4b2bd07d22b0ca9be443/internal/service/iam/role.go),
[User resource](https://github.com/hashicorp/terraform-provider-aws/blob/e449e05eb24b58213c3c4b2bd07d22b0ca9be443/internal/service/iam/user.go).

Recommendation: target the declared CLI/SDK workflows first. If Terraform is an
M1 requirement, add the provider's read/update/tag/cleanup operations and probe
configuration to the approved scope, with actual plan/apply/destroy evidence.
Do not return empty attached-policy/instance-profile lists merely to satisfy the
provider without defining their security and compatibility meaning.

## Policy and signature traps

Same-account direct-user trust can grant AssumeRole without an identity allow;
trust in the account delegates permission and needs an identity allow. Sessions
can have additional limiting policies; the proposed slice rejects those fields
rather than silently dropping their restrictions.
[AssumeRole reference](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html).

IAM documents that user principal ARNs in trust policies bind to unique principal
IDs. A deleted/recreated name must not inherit a previous direct trust grant.
[Principal reference](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html).

Condition semantics vary by operator, especially with missing keys. Restricting
the initial policy grammar avoids inventing a general evaluator: reject unknown
conditions before storage, and test the selected ExternalId operator explicitly.
[Condition reference](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html).

SigV4 canonical encoding differs from ordinary form encoding; preserve raw
payload bytes and independently test canonical query/header behavior.
[Signing reference](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html).
Common error documentation describes a 15-minute request-time window, but exact
wire codes and ordering still require deployed observations.
[Common errors](https://docs.aws.amazon.com/IAM/latest/APIReference/CommonErrors.html).

## Native platform and advisory follow-up

FreeBSD 15.1 release alone is insufficient patch provenance. The 2026-09-29 jail
and kqueue advisories identify fixes at 15.1-RELEASE-p4. Require patched kernel
and userland, reboot where advised, and applicable-advisory review before a
native product validation run. This is selected advisory evidence, not a claim
that every advisory has been reviewed or the M0 smoke VM was patched.
[Jail advisory](https://www.freebsd.org/security/advisories/FreeBSD-SA-26:66.jail.asc),
[kqueue advisory](https://www.freebsd.org/security/advisories/FreeBSD-SA-26:65.kqueue.asc),
[full index](https://www.freebsd.org/security/advisories/).

OpenBSD 7.9 has published errata through 030 on the reviewed page. Record applied
syspatches and check applicability at validation time; a successful shell smoke
does not establish patch currency.
[OpenBSD errata](https://www.openbsd.org/errata79.html).

Go 1.27.1 includes fixes affecting packages used by the proposal, including
encoding/json and net/http. It is the current candidate from official download
metadata; archive checksums are already recorded. Native execution and
vulnerability applicability are still gates rather than inferred success.
[Go release history](https://go.dev/doc/devel/release#go1.27.1).

## Result and remaining evidence

The [M1 design proposal](../../milestones/M1-compatibility-identity/README.md)
turns this evidence into a reviewable developer scope. Research is sufficient
to propose that restricted design; runtime interoperability, transitive locks,
wire-error observations, native patches and measured performance are unproven.
The Test Design Document identifies the tests and manual reference-account gate
needed before a compatibility release claim.
