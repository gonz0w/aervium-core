# M1 raw Query error checks

Approved scope: Core PR #4, operation contract transport/common fields and
TDD section 7, M1-ERROR-001 with M1-QUERY-002 and signing/recovery families.
These assertions check the current developer wire contract. Live AWS error
spelling, status and ordering remain unobserved pending the authorized reference
gate; this table does not assert AWS equivalence.

Raw negative calls use the official SDK signer, protected explicit loopback TLS
and no proxy/redirects. The listener determines the expected XML namespace,
including when the signing scope deliberately names the wrong service. The
validator requires exactly one `ErrorResponse`, one `Error` with one each of
`Type`, `Code`, `Message`, and one root `RequestId`. Every element uses the
listener namespace. RequestId must be 32 hexadecimal characters and equal the
response header. Caller assertions still require the exact expected HTTP status.
The decoded Type is Sender for 4xx and Receiver for 5xx.

Malformed XML, missing/duplicate/unknown fields, nested leaf content, unexpected
attributes, multiple roots, trailing non-whitespace, DTDs and unrelated processing
instructions reject. Namespace declarations, comments and whitespace are supported.
An initial declaration must start at byte zero and specify XML 1.0, with optional UTF-8 encoding and
valid standalone attributes in declaration order; malformed/duplicate declarations
reject rather than inheriting the standard decoder's permissive processing-instruction behavior. Body acceptance remains bounded at
64 KiB; the harness additionally rejects empty/whitespace-only messages or
messages over 1,024 decoded bytes. These are harness admission limits, not new
Core API quotas or a general AWS message-length claim. No raw error text,
credential, token or generated request ID is added to published reports.

| Existing report cases | Listener | HTTP / code expected | Stable report family |
| --- | --- | --- | --- |
| `unsigned` | STS | 403 / MissingAuthenticationToken | IAM-SIGV4-002 |
| `body-tamper`, `wrong-service`, `wrong-region` | STS | 403 / SignatureDoesNotMatch | IAM-SIGV4-002 |
| `expired-request` | STS | 400 / RequestExpired | IAM-SIGV4-003 |
| `duplicate-action` | STS | 400 / ValidationError | M1-QUERY-002 |
| `unsupported-action` | STS | 400 / InvalidAction | M1-QUERY-002 |
| `iam-routing`, `iam-listener-rejects-sts-action` | IAM | 400 / InvalidAction | M1-QUERY-002 |
| `empty-user-field-rejected`, `duplicate-user-field-rejected`, `unsupported-create-field-rejected` | IAM | 400 / ValidationError | M1-QUERY-002 |
| `unsupported-session-field-Policy`, `unsupported-session-field-SerialNumber`, `unsupported-session-field-Tags.member.1.Key`, `unsupported-session-field-SourceIdentity` | STS | 400 / ValidationError | M1-QUERY-002 |
| `precommit-ACTION-truncated-wire-rejected` for eight recovery mutations | IAM | 400 / InvalidParameterValue | IAM-ATOMIC-001 |

All sixteen negative raw SDK cases and eight truncated-request recovery barriers
now require the same complete error envelope. Case IDs/names, the combined
180-case SDK/operator workload, separate 77-case recovery report and schemas are
unchanged. Recovery still checks preserved state through public reads after the
correlated rejection barrier. This does not replace SDK error decoding tests or
prove every error for all 23 operations. Success-envelope and field coverage
remain separate; see [SDK fields](sdk-field-contract.md).

## Regression and fuzzing

`TestQueryErrorEnvelope` checks synthetic IAM/STS Sender and Receiver envelopes;
`TestQueryErrorEnvelopeRejectsCorruption` covers independent malformed fields,
framing, namespace, request-ID and expectation substitutions. Receiver coverage
here is synthetic, not a newly observed real-process failure response.
`FuzzQueryErrorEnvelope` mutates bounded synthetic XML and requires accepted
responses to retain service, code, error-type/status-class and request-ID binding.
The target makes no network calls or Core imports.

`make go-quality` includes a 30-second/four-worker run of the new target, ordinary
unit/race/static/security/vulnerability checks and BSD cross-builds. A reviewed
ten-minute-per-target run remains required on the intentional final release pair.
Historical nine-target evidence does not cover this validator and stays intact.
The [current complete-inventory checkpoint](https://github.com/gonz0w/aervium-core/blob/665e5ba7b1e245acb0726f2f3ad7fc5213d377fa/docs/testing/M1-release-fuzz-evidence-2026-10-04.md) executes this target at
Conformance `8cc2213896d5d96a7db543d47d3634712491eae9` for 605 mutation seconds,
with 26,630,418 executions and independently verified source/toolchain/log/corpus
provenance, as one of all eleven passing targets. Aggregate evidence awaits
maintainer review; final candidate acceptance remains separate.

```sh
sh tools/go.sh test ./internal/probe -run '^TestQueryErrorEnvelope' -count=1
sh tools/go.sh test ./internal/probe -run '^$' -fuzz '^FuzzQueryErrorEnvelope$' -fuzztime=30s -parallel=4
make go-build
python3 tools/run-local-probe.py --roles --diagnostics --server /absolute/reviewed/aervium-dev
AERVIUM_RECOVERY_SERVER=/absolute/reviewed/aervium-dev sh tools/go.sh test -race ./internal/probe -run '^TestResponseRecoveryPublicIntegration$' -count=1
```

The amd64 performance measurement remains deferred at the maintainer's request.
Final native execution, extended fuzz, full expected/observed reference and
field traceability, CLI and other M1/C1/C2 gates remain open.
