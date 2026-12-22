# M2 v1 secret-format components

Scope: isolated byte implementation, tracked in [Core #80](https://github.com/gonz0w/aervium-core/issues/80).
The format was admitted by maintainer merge of
[Core #79](https://github.com/gonz0w/aervium-core/pull/79), revision
`23d1aad9b3fb7a0db6514d356aac0156846022ac`. The
[admitted specification](../milestones/M2-bootstrap-control-plane/key-envelope-format-v1.md)
and its [original vector receipt](../milestones/M2-bootstrap-control-plane/key-envelope-vectors-v1.json)
retain their exact historical bytes/provenance.

## Implemented boundary

[`internal/secretformat`](../../internal/secretformat/keyring.go) supplies bounded
stream/byte parsing, private canonical ring encoding and authenticated envelope
opening. It uses the Go standard library and adds no module dependency.
The ring is immutable after parsing and has no active-key preference. The caller
supplies the authoritative environment/account/record/purpose/wrapping-ID context.
Only that exact retained key is tried. Envelope lengths/header/context are checked
before key lookup and AEAD construction; authentication failure returns nil
plaintext. Errors are fixed strings without input, key material or wrapped errors.
Ordinary ring formatting, including `%#v`, redacts its material.

The JSON decoder is consumed through nonrecursive, exact-shape token readers:
root object, keys array, entry object, scalar fields. Any other container rejects
immediately. Decoded member names are case-sensitive and unique, version is
the exact integer token `1`, and key material requires the restricted alphabet,
strict unused-bit decoding and exact re-encoding. A bounded iterative lexical
scan rejects unpaired surrogate escapes before Go can replace them. Encoding
sorts IDs and emits the admitted compact ASCII form with one LF.

`ReadKeyRing` reads at most 16,385 bytes from an already supplied stream; it
does **not** establish file custody. Its future caller must first perform all
native descriptor, ownership, ACL, path and substitution checks. The canonical
encoder returns private bytes but writes no files or persistent state. There is
no production `Seal`, random-key generator, configuration, listener or database
integration in this package. Test-only sealing reconstructs the admitted public
patterns and supplies synthetic random-nonce fixtures.

## Regression traceability

| Test | Contract assertions |
| --- | --- |
| [TestRecoveryStageKeyRing](../../internal/secretformat/stage_test.go) | Preserve retained versions, reject duplicate material or IDs, enforce the 16-key limit and compare parsed readback independent of order. [Recovery staging](../milestones/M2-bootstrap-control-plane/backup-manifest-v1.md#stage-wrapping-keys-for-recovery) also checks the ledger. |
| TestKeyRingCanonical | Approved two-entry length/SHA-256, sorted canonical bytes/LF, fresh output and redacted value/pointer formatting |
| TestKeyRingAlternateJSONAndBounds | Whitespace/member/entry ordering, valid decoded escapes, exact 16-KiB byte boundary and 16/17-key boundary |
| TestKeyRingRejectGrammar | Missing/unknown/case-altered/duplicate members including escaped aliases; wrong scalar/container types and exact version tokens; malformed UTF-8/BOM, surrogate escapes, ID/material encoding, duplicate IDs/material, nesting and truncation |
| TestKeyRingStreamErrors / TestSurrogateLexicalBoundary | Infinite/growing input cap, private reader-error suppression, nil/empty rings, paired/unpaired/escaped surrogate lexical cases |
| TestEnvelopeApprovedVectors | All seven admitted fixtures, reconstructed maximum vector hashes/tag, all five purposes, authenticated open, each context binding, key material, header/payload mutations and synthetic random-nonce output |
| TestEnvelopeContextAndKeySelection | Zero IDs, account byte grammar, unknown purposes, absent rings/IDs, no same-material ID fallback and explicit second-key decryption |
| TestEnvelopeStructuralAdmission | Minimum/maximum/declared sizes, all truncations, authenticated malformed header/empty/oversized plaintext, every unknown purpose and matched-context header tampering |

The [fuzz inventory](release-fuzz.md) adds `FuzzKeyRing` and `FuzzEnvelope` to the
full risk-sensitive lane, each for 30 seconds. During iteration use
`sh tools/go.sh test ./internal/secretformat -count=1`; before review run one
`make go-quality` plus `make check lint test secrets`. The full run includes the
existing public/developer integration tests, race checks, all ten Core fuzz
targets and FreeBSD amd64/arm64 and OpenBSD amd64 cross-builds. A cross-build
does not qualify native deployment or filesystem custody. Extended fuzz and
native/client qualification are batched at the completed first-slice checkpoint.

## Remaining acceptance

These are the byte subsets of TDD M2-KEY-001/002. Neither named scenario is
complete: native file admission/lifecycle, typed secret codecs, dump/WAL/log
exclusion, startup and runtime integration remain open. M2-KEY-003 remains
entirely open; production encryption must await confirmed durable attempt
reservations and crash/ambiguity/exhaustion qualification. Schema, config/CLI,
provisioning, backup/restore and rotation need their corresponding admission
and implementation reviews. Existing ephemeral behavior and its public API
scope are unchanged. AWS work and native AMD64 measured performance remain
deferred; no M1/M2 release or compatibility gate closes here.

The later [typed read-only reader](M2-typed-payload-reader.md) adds admitted
plaintext decoding on top of authenticated Open under Core #153. This does not
retroactively add typed runtime/custody evidence to the original component
receipt, and encoders/certificate/reservation integration remain separate.
