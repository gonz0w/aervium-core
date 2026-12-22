# Test evidence and its limits

A test result applies to the source, tools, platform and inputs recorded
with it. To investigate a claim, start with the behavior, find the test
that measures it, then check which build actually ran.

## Identity and clients

| Question | Start with | Evidence boundary |
| --- | --- | --- |
| Which operations exist? | [IAM and STS contract](../milestones/M1-compatibility-identity/operation-scope.md) and [implementation matrix](../compatibility/M1-identity-probe.md) | Developer scope and the fields each operation accepts |
| What did clients observe? | [SDK cases](../../conformance/docs/testing/M1-operation-traceability.md) and [raw transport](../../conformance/docs/testing/raw-query-transport-contract.md) | Public responses, independent of the server implementation |
| What did the operator inspect? | [Process and failure cases](../../conformance/README.md#operator-tests) | Fixture lifecycle, isolation, cleanup and audit checks |
| Which Console features are implemented? | [Console support matrix](../../console/docs/compatibility/c0-identity.md) and [test plan](../../console/docs/milestones/C0/TDD.md) | Source behavior and outstanding browser, deployment and native tests |
| What ran on BSD? | [Patched M1 qualification](M1-patched-local-qualification-2026-10-09.md) and [Conformance results](../../conformance/docs/testing/M1-local-qualification-2026-10-09.md) | Dated October 9 results for the recorded source pair and toolchain |

[M1 development acceptance](https://github.com/gonz0w/aervium-core/issues/1)
and [release qualification](https://github.com/gonz0w/aervium-core/issues/120)
answer different questions. The [combined toolchain](../engineering/go-1.27.5-security-review.md)
postdates the October reports. Keep earlier source identifiers, tool versions,
failed attempts and skipped checks with those reports.

## Durable identity

The [M2 test design](../milestones/M2-bootstrap-control-plane/TDD.md)
lists the required scenarios. The following evidence covers individual parts
of the design while runtime activation remains disabled.

- **Schema and catalog.** Compare the [offline installer check](../milestones/M2-bootstrap-control-plane/schema-install-source-v1.md#check-the-installer-offline)
  with the [native schema fixture](M2-schema-native-fixture.md) and
  [installed catalog requirements](../compatibility/M2-installed-catalog-bindings.md).
- **Custody and records.** Follow the [key file](M2-key-custody-components.md),
  [typed reader](M2-typed-payload-reader.md) and [typed encoder](M2-typed-payload-encoder.md).
- **Restart and requests.** Review [state loading](M2-durable-restart-composition.md),
  [IAM and STS](M2-durable-iam-source.md) and [audit export](M2-audit-export-source.md).
- **Recovery.** Run `make recovery-check` from the root with [prepared tools](../engineering/development.md).
  [Compare audit copies](M2-audit-export-source.md#check-an-audit-interval) to check that a selected interval survived unchanged.
  The [offline backup rehearsal](../milestones/M2-bootstrap-control-plane/backup-manifest-v1.md#rehearse-recovery-decisions-offline)
  uses synthetic inputs to [build restore and rotation candidates](../milestones/M2-bootstrap-control-plane/backup-manifest-v1.md#build-a-recovery-candidate).
  A real restore needs its own verification.

## Historical record

The [earlier testing index](https://github.com/gonz0w/aervium-core/blob/0de0f24fba7c8166819fbc19c90e8357decc0df7/docs/testing/README.md)
preserves the sequence of native checkpoints, interrupted runs, cleanup
findings and packet observations. See also the [testing strategy](strategy.md)
and the [native BSD guide](native-bsd-identity.md).

The former README files collected individual PRs, test counts, limitations,
tool changes and earlier setup instructions. These snapshots preserve that
narrative at [the revision immediately before the documentation overhaul](https://github.com/gonz0w/aervium-core/commit/0de0f24fba7c8166819fbc19c90e8357decc0df7).
Use the [current setup guide](../engineering/development.md) for new work.

| Component | Original narrative at `0de0f24` | Detailed records |
| --- | --- | --- |
| Core | [Core evidence and implementation history](https://github.com/gonz0w/aervium-core/blob/0de0f24fba7c8166819fbc19c90e8357decc0df7/README.md) | [Core tests and receipts at 0de0f24](https://github.com/gonz0w/aervium-core/tree/0de0f24fba7c8166819fbc19c90e8357decc0df7/docs/testing) |
| Console | [Console implementation history](https://github.com/gonz0w/aervium-core/blob/0de0f24fba7c8166819fbc19c90e8357decc0df7/console/README.md) | [Console test records](../../console/docs/testing/) |
| Conformance | [Probe and operator evidence](https://github.com/gonz0w/aervium-core/blob/0de0f24fba7c8166819fbc19c90e8357decc0df7/conformance/README.md) | [Conformance test records](../../conformance/docs/testing/) |

For offline access in a clone with that commit, run the following from the
root. Replace the path with `console/README.md`, `conformance/README.md`,
`docs/README.md` or `docs/testing/README.md` to view the other snapshots.

```sh
git show 0de0f24fba7c8166819fbc19c90e8357decc0df7:README.md
```

Old repository URLs and the BSD Cloud name identify historical inputs.
See the [rename record](../engineering/aervium-rename.md).

[Verification policy](../policy/verification.md) · [Milestones](../milestones/README.md) · [Documentation](../README.md)
