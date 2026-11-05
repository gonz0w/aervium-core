# GitHub configuration in the combined repository

Only repository-root `.github` workflows, Dependabot configuration, CODEOWNERS and
issue/PR templates are repository configuration. The copies under
`console/.github/` and `conformance/.github/` are retained source and provenance;
GitHub does not activate them as component workflows or independent policies.
Root checks still inspect their content, action pins and permissions.

Root ownership covers all three components without changing the existing owner
or review protections. Root Dependabot names actual nested module/manifests;
source changes here do not change repository visibility or settings. Existing
tracker URLs remain at their original targets until a reviewed tracking cutover.

The root native workflow remains Core-only. Do not promote a retained component
native recipe without separately reviewed source layout and qualification.
Preparing/importing these files does not authorize publication, runner startup,
workflow enablement, historical bootstrap reuse or a passing required status.
See [current checks](../docs/engineering/local-ci.md) and
[execution policy](../docs/policy/execution.md).
