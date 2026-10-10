# ADR-0004 — Local wrapping-key file for unattended lab restart

Status: Accepted, 2026-10-10. Owner: @gonz0w.
Maintainer custody preference: **unattended restart using an owner-restricted
local key file**, explicitly selected on 2026-10-10. The complete first-slice
design was subsequently approved through PR #72.
Related: [EDD](../milestones/M2-bootstrap-control-plane/EDD.md),
[TDD](../milestones/M2-bootstrap-control-plane/TDD.md).

Approved by maintainer merge of [Core PR #72](https://github.com/gonz0w/aervium-core/pull/72), 2026-10-10, revision `403b93d408699615ad6d2064ff3969324b7b2a6f`.

## Context and alternatives

SigV4 verification needs recoverable signing-secret material; password hashing
does not replace it. Compare operator unlock, an owner-restricted local key file
and an independently operated OpenBao service. Operator unlock prevents
unattended restart. OpenBao adds bootstrap/seal/service recovery obligations
that are not yet admitted for this lab. The maintainer chose the local file.

## Decision

Store random versioned 256-bit wrapping keys in a strictly bounded service-owner
0600 regular file under a 0700 owned directory, separately from database data,
ordinary backups and temporary profiles. Perform descriptor-based path/owner/
permission admission and never take key bytes from arguments, ordinary
environment variables or public outputs. The database records the active key
ID; it stores authenticated ciphertext, not the wrapping key.

Use the Go standard-library random-nonce AES-GCM wrapper with versioned
environment/account/purpose/record/key associated data and conservative durable
encryption-attempt limits. Approve the exact envelope/key/config encodings and
test vectors before provisioning. Wrong/missing/tampered material fails closed
without automatic rebootstrap.

Normal restart retains customer state, credentials, sessions and endpoint trust.
Restore is an explicit isolated authority-reset workflow: fresh wrapping key,
revoked old user keys/sessions and fresh endpoint/cursor trust, followed by one
new bootstrap profile. Offline rotation first persists both old/new keys, then
atomically re-encrypts DB state; retain old keys needed by retained backups.

## Threat boundary and operator obligations

Database/ordinary backup disclosure alone lacks the separately kept wrapping
key, assuming correct custody. Same-host root, writer compromise or a combined
database/key-file backup can disclose secrets. This design does not claim host
compromise protection, complete memory zeroization, HA or unattended recovery
after loss of all usable key versions.

The operator independently preserves necessary key versions, restricts access,
verifies backups and maintains the accepted retention policy. Unattended restart
requires the local file to be available. Corrupt/missing files require operator
recovery; they cannot become a new empty identity store.

## Validation, revisit and supersedes

Verify native file/descriptor races, every envelope binding, counter exhaustion,
provision/profile delivery failure, interrupted rotation, retained-backup restore
and rejection of all pre-restore authority. Revisit for public/HA deployment,
multiple operators or requirements for independent hardware/secret-service
custody. Supersedes no existing M1 ephemeral secret/reset contract.
