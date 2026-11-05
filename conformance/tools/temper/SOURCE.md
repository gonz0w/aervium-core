# Retained Agent Temper policy-selection helper

This directory retains unchanged upstream source outside the immutable
`.agent-temper/` documentation bundle. It adds a manual structural inspection;
it does not select policy or connect a check to CI.

| Field | Retained source |
| --- | --- |
| Upstream | [gonz0w/agent-temper](https://github.com/gonz0w/agent-temper) |
| Revision | `781a4b9f71d002b93bc4ad26669d01a3b37c482e` |
| Original path | `tools/check_policy.py` |
| Local path | `tools/temper/check_policy.py` |
| Helper SHA-256 | `e61f9bac92fc5296c3f12182f6490ed957006da36cba9f2900213af864cd2d9c` |
| License SHA-256 | `1bc9ce76b659a58c7b8edb88304880f36fd2a005f7b7f3349d1efc860d8deb87` |
| Rights | BSD-3-Clause; copyright (c) 2026 Agent Temper contributors; unchanged [LICENSE](LICENSE) retained with all conditions and disclaimer. |
| Modification | None. |

Source: [immutable helper](https://github.com/gonz0w/agent-temper/blob/781a4b9f71d002b93bc4ad26669d01a3b37c482e/tools/check_policy.py)
and [immutable license](https://github.com/gonz0w/agent-temper/blob/781a4b9f71d002b93bc4ad26669d01a3b37c482e/LICENSE).
The local provenance record is bound by this consumer revision. Update or removal
uses the existing issue/review and owner-decision rules in [PROJECT.md](../../PROJECT.md).

## Manual command and limits

Prerequisites: Python 3.11+ standard library, a permitted executor under the
[execution policy](../../docs/policy/execution.md#current-execution-boundary),
and check authority for the owning issue. Run from the repository root
with an explicit review date, for example:

```sh
python3 tools/temper/check_policy.py --root . --manifest policy.toml --as-of 2026-10-27
```

Set `--as-of` to the actual review date. Expected structural success has exit zero
and an empty `errors` array. Preserve the exact inputs, date, executor, output and
exit status in the owning work record; record unavailable execution as blocked/not
run. A structural error blocks reliance on the selection until corrected through
the existing process. Do not waive checks, bypass hooks or start an executor to
obtain a result.

The [execution policy](../../docs/policy/execution.md) and
[verification policy](../../docs/policy/verification.md) control this check. This
command grants no new executor, retry, check-publishing authority or integration
exception. Before relying on this new
check, preserve meaningful positive, rejection and failure evidence from a
permitted executor. Structural success does not prove policy meaning, conflict
resolution, owner approval, actual routing, source trust, execution authority or
product/native/release qualification. Existing required gates remain separate.
