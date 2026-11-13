# Durable IAM source validation

Base: signed reviewed `be0693b24f1d8e021468182d5d6b0056d5711828`.
The [connected source](../milestones/M2-bootstrap-control-plane/durable-iam-source-v1.md)
implements actual intended production IAM/STS authentication, authorization,
mutation, private generation/Seal, document and export calls behind false native
activation. Source composition does not supply acceptance for those effects.

The inspected `TestDurableIAMPure` and `TestDurableIAMQueryPure` selections use
literal public metadata, compiled policy/trust decisions, fake executor results,
public body parsing and XML projection. They cover current policy denial, immutable
role/user binding, original document selection, ordering/filter/continuation,
large-role response pagination, fulluint64 generation/gaps/exhaustion, expiry,
POST-body preservation, unconfirmed result withholding and null private entry.
Direct private scheduling regressions use fake bookkeeping metadata to prove a
confirmed reservation stays consumed while expired actor/proposed-session metadata
prevents Seal; no cryptographic operation is invoked.
The existing `TestDurableRuntimePure` regression now uses the actual STS empty
status representation and refuses an IAM Active status on a session.

Child/worker selections exercise private fake SQL/session/framer boundaries for
fixed DML, slots/history/quota/aggregate rules, audit-capacity reservation,
metadata-only proposals, document framing, PrepareMutation → fresh persisted
time → CommitMutation, final expired-authority rollback, exact commit/rollback/unknown results
and original-stage rejection. Positive fake transactions do not authenticate a
ciphertext, a PostgreSQL server or a native cleanup. The UPDATE1/DELETE1 framer
regression admits only exact fixed compiled command shapes, not arbitrary tags.

[Exporter tests](M2-audit-export-source.md) cover finite original SQL/file/checkpoint
ordering and uncertainty with pure seams. Selected tests do not execute entropy,
credential/profile parsing or generation, HMAC/Seal/private opens, native sources,
root helpers, database workers, files, listeners or actual provisioning/restart.
Host/FreeBSD quality and cross-compilation are source checks; crossbuilt executables
are never run. Required complete positive material, native/runtime/Console/SDK and
aggregate/publication gates remain held, with historical failures preserved.

The protocol7 worker is pinned by the [source-build manifest](M2-durable-iam-export-worker-source-build-2026-10-22.json); it was cross-built only, never installed or executed.
