# Personal M1 local testing

For a new checkout use the [combined identity demo](../../../docs/getting-started.md#run-the-local-identity-demo).
The following instructions preserve the October 2026 two-repository procedure.
The maintainer later [accepted M1 development](https://github.com/gonz0w/aervium-core/issues/1).
[Release review](https://github.com/gonz0w/aervium-core/issues/120) remains separate.

## Historical preview and current source

The selected preview and results below describe the dated Go 1.27.2 candidates.
For current source builds, follow the active pins and
[combined Go toolchain](../../../docs/engineering/go-1.27.5-security-review.md).
Do not restore a vulnerable compiler to reproduce these instructions or claim
that the historical 180-case/native evidence qualifies a patched build. Record
current source identities and fresh applicable results before personal acceptance.
The procedure below grants no new native or operational execution authority.

Use the merged [Core #65 developer certificate correction](https://github.com/gonz0w/aervium-core/pull/65)
and matching [Conformance Go 1.27.2 patch](../engineering/go-1.27.2-security-review.md).
The [selected local qualification](M1-local-qualification-2026-10-09.md) is complete
at merged Core `5a92996` / Conformance `d6755fb`, pending evidence review and
your personal testing. This is a C0 developer preview, not a released C1/C2
candidate. The scope is 23 IAM/STS operations; there is no M1 Console UI, compute,
object storage or durable identity database. Restarting resets all identities.
No real AWS account, profile, budget or credentials are needed.

The [merged host demonstration](M1-patched-host-smoke-2026-10-09.json) records 180
SDK/operator/audit passes and strict TLS/negative controls at those exact clean
Go 1.27.2 sources. Automation demonstrates the instructions; it does not record
your personal testing. Documentation-only merges do not require another full
qualification; record the actual revisions you build below.

## Build the reviewed sources

Use clean Core and Conformance checkouts and record their `git rev-parse HEAD`
values. Build only the developer executable and independent probe for this
personal session; a full suite is a separate qualification checkpoint.

From Core:

```sh
make tools go-tools
make go-build
git rev-parse HEAD
```

From Conformance:

```sh
make tools go-tools
sh tools/go.sh build -trimpath -o bin/identity-probe ./cmd/identity-probe
git rev-parse HEAD
```

The reviewed Go SDK and standard-library server use the pinned toolchain and
module locks. Tool bootstrap may retrieve reviewed development dependencies;
the personal probe connects only to the explicit HTTPS loopback fixture.
Do not install or configure a host AWS CLI for this guide. Its separate approved
use remains inside the existing isolated VM.

## First personal check

From Conformance, substitute the absolute path to the Core executable you built:

```sh
umask 077
mkdir -p .tools
python3 tools/run-local-probe.py --roles --diagnostics \
  --server /absolute/path/to/aervium-core/bin/aervium-dev \
  > .tools/maintainer-local-smoke.json
python3 - <<'PY_CHECK'
import json
from pathlib import Path
report = json.loads(Path('.tools/maintainer-local-smoke.json').read_text())
failed = [case['name'] for case in report['cases'] if not case['passed']]
print('Passed:', report['passed'])
print('Cases:', len(report['cases']))
print('Failed case names:', failed)
raise SystemExit(0 if report['passed'] and len(report['cases']) == 180 and not failed else 1)
PY_CHECK
```

Expect `Passed: True`, `Cases: 180` and an empty failed-name list. This covers user,
key, policy, role/trust and session lifecycles, permitted/denied calls, diagnostics
and private runtime audit checks. The operator runner stops the process and
verifies fixture deletion before publishing the report. This focused check uses
no VM, real session-expiry wait, hosted Actions job or full Go suite.

## Inspect a running instance

In terminal A, start Core and leave it running:

```sh
bin/aervium-dev
```

Its startup JSON supplies `iam_endpoint`, `sts_endpoint` and `bundle_path`.
The credential values remain inside the protected bundle. In terminal B, from
Conformance, set only the two metadata values copied from that startup JSON:

```sh
AERVIUM_BUNDLE=/absolute/path/from/startup/credentials.json
AERVIUM_IAM_ENDPOINT=https://127.0.0.1:PORT_FROM_STARTUP
curl --fail --silent --show-error --noproxy '*' \
  --cacert "${AERVIUM_BUNDLE%/*}/ca.pem" \
  "${AERVIUM_IAM_ENDPOINT}/health"
bin/identity-probe -roles -diagnostics -bundle "$AERVIUM_BUNDLE"
```

Health should report service `iam` and `ready: true`. The direct probe should
report 178 passing SDK/diagnostic cases; the automatic runner adds the two private
audit checks for its 180 total. The direct probe mutates its disposable fixture;
use a new process for each repeat rather than assuming every integration helper
can safely share an already-used fixture. TLS/hostname verification stays on.

Press Ctrl-C in terminal A. The fixture directory should disappear and the old
bundle should be rejected if supplied to the probe. Start a fresh process and
use its new metadata for another session. Do not reuse old keys, tokens or CA.
A hard kill can leave a private directory; follow the existing cleanup runbook
rather than deleting an unrelated path.

## Feedback and remaining gates

Record the two source revisions, which command you tried, expected/actual behavior
and failed case names. Safe aggregate reports may accompany feedback; keep bundle
contents, credentials, tokens, policy/response captures and raw audit logs private.
Maintainer personal testing has not happened merely because automation passed.

The [historical CLI/SDK refresh](client-workflows.md#historical-pre-patch-local-refresh--2026-10-08),
BSD checkpoints, fuzz/artifact review and
final candidate acceptance retain their exact source boundaries. AWS work stays
[deferred until local completion and your personal testing](M1-aws-reference-plan-2026-10-08.md).
Even then, an explicit decision is required to resume it. Dedicated native AMD64
performance remains separately deferred. This guide does not close M1 or claim
observed AWS equivalence.
