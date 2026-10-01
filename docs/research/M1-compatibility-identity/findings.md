# M1 initial compatibility and identity findings

Date: 2026-10-01. Status: source research in progress; no approved design.

## Question

What protocol, identity semantics, and client behavior must an explicitly scoped
M1 IAM/STS subset preserve? Which evidence is still needed before its PRD, EDD,
and Test Design Document can be approved?

## Current evidence

The [manifest](manifest.md) and [artifact records](artifacts.json) pin the sources.
The IAM model has 180 operations at API version `2010-05-08`; STS has 11 at
`2011-06-15`. These counts cover the upstream published surface, not the M1 scope.
Both service models declare `awsQuery`; their SigV4 signing names are `iam` and
`sts`, respectively. Pinned model paths, Git blob IDs, and raw SHA256 values are
recorded in the artifact file.

AWS documents GET and POST Query requests, an `Action` parameter, XML responses,
and HTTPS for IAM/STS. M1 must therefore investigate Query serialization and XML
error envelopes alongside signature verification. A JSON-only API would not
satisfy these clients. [AWS Query documentation](https://docs.aws.amazon.com/IAM/latest/UserGuide/programming.html).

The pinned model endpoint tests include custom endpoints and reject combinations
with FIPS or dual stack. This is source evidence for client configuration cases
to exercise; it does not establish how every pinned client resolves its signing
region. Endpoint URLs, signing service, and signing region require separate tests.

`GetCallerIdentity` returns account, ARN, and principal ID, including role-session
identity. AWS documents that it requires no action permission and still works
with an explicit deny on that action. It is a candidate first interoperability
probe. Authentication and policy evaluation must be tested separately; this
exception is not a general authorization rule.
[Operation reference](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html).

AWS policy evaluation includes explicit deny precedence, combinations of
identity and resource policies, and restrictions from boundaries and organization
policies. A small M1 subset needs an explicit supported-policy matrix and stated
behavior for unsupported policy features. Cross-account, role-session, and trust
policy cases need further research before choosing semantics.
[Evaluation reference](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html).

FreeBSD 15.1 and OpenBSD 7.9 have already passed the M0 shell/hook smoke test;
they are candidates for later native product testing. The FreeBSD support table
also lists 14.5 and 14.4, while its 15.0 row has a 2026-09-30 expected EoL.
15.0 should not be adopted without refreshed support evidence.
[FreeBSD support](https://www.freebsd.org/security/),
[OpenBSD release](https://www.openbsd.org/79.html).

## Experiments and observed behavior

Only source retrieval, JSON/model inspection, and hash verification were
performed for this snapshot. No AWS service request, Terraform apply, client
conformance run, product benchmark, or native Go build was performed. M0 smoke
tests establish foundation shell/hook behavior only.

## Remaining research and alternatives

- Define the exact IAM/STS operation and policy subset, identifiers, pagination,
  error mapping, consistency, session expiry, and credential lifecycle.
- Inspect CLI/SDK/provider custom endpoints, retries, validation probes, signing
  regions, and license/dependency constraints at the pinned source commits.
- Compare hand-written Query/XML handling with model-assisted generation through
  a scoped experiment; neither approach is selected.
- Record client executable/module checksums and run reproducible offline protocol
  probes before claiming client compatibility.
- Review current OS errata, Go advisories, patch levels, native target support,
  and any candidate dependency's license/maintenance status.
- Identify a safe reference-account path and cost boundary before live AWS tests.
  Follow the existing account safety policy; no account setup is needed for this
  source-only pass.
- Turn verified findings into proposed PRD/EDD/TDD documents and a conformance
  matrix. Product implementation remains gated on their approval.

## Recommendation

Continue protocol and client research, starting with the signed
`GetCallerIdentity` probe and a narrowly documented IAM/STS candidate subset.
This is a research recommendation, subject to the maintainer's design review.
