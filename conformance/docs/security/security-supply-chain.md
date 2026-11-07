# Security and Software Supply Chain Baseline

## Repository controls

- least-privilege GitHub roles;
- required PR review;
- CODEOWNERS for sensitive paths;
- protected/ruleset-controlled main and release tags;
- signed canonical commits/tags;
- secret scanning/push protection where available;
- dependency review;
- code scanning/security tooling as code appears.

## CI controls

- read-only token by default;
- no secrets to untrusted PR code;
- pin actions by immutable SHA;
- no unreviewed generated scripts fetched and piped to a shell;
- release credentials only in protected release jobs;
- artifacts flow forward from tested jobs rather than being silently rebuilt differently.

## Go security

Use Go's vulnerability database through `govulncheck`, which reports vulnerabilities reachable through project call paths rather than only package presence.

## Provenance and SBOM

Public binary releases should include:

- cryptographic checksums;
- software bill of materials;
- build provenance/attestation;
- source commit/tag identity;
- pinned toolchain/dependency manifest.

## Open-source health

Run OpenSSF Scorecard periodically as an external signal for repository security hygiene. Do not optimize blindly for a numeric score; use individual checks as actionable review inputs.

## Security reports

Each repo includes a `SECURITY.md` describing private reporting. Security defects must not be forced into public issue disclosure before a fix is coordinated.

## Threat modeling

Every milestone EDD includes a threat-model section. Security-sensitive milestones (IAM, networking, KMS/secrets, metadata, admin API) receive explicit abuse cases in their TDDs.
