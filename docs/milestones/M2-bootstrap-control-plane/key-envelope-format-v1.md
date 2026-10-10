# M2 wrapping-key file and secret envelope — version 1

Status: Admission candidate, 2026-10-10; owner @gonz0w.
Review issue: [Core #78](https://github.com/gonz0w/aervium-core/issues/78).
Parent contracts: [EDD](EDD.md), [TDD](TDD.md), [ADR-0004](../../adr/0004-m2-local-key-custody.md).
Dependency admission is accepted through
[Core #77](https://github.com/gonz0w/aervium-core/pull/77), merge
`831a88e9e45a109f4ba609f48bf44d0a9c027d60`.

Maintainer acceptance admits the two encodings below for isolated component
implementation. It does not approve provisioning, database DDL, operator
CLI/config, typed secret payload codecs, backup manifests or listeners. Those
formats and durable reservation integration must be reviewed before their use.
No product key or persistent state is created by this specification/vector PR.

## Wrapping-key file grammar

The file is one UTF-8 JSON object of **1–16,384 bytes**, including whitespace.
It has exactly three decoded, case-sensitive member names: `format`, `version`
and `keys`. `format` is the string `aervium-wrapping-keys`; `version` is the JSON
integer token `1`. Reject `1.0`, `1e0`, quoted numbers, nulls and booleans.
`keys` is an array of **1–16** objects, each with exactly `id` and `key`.

An `id` is exactly 32 lowercase hexadecimal ASCII characters, representing
a nonzero 16-byte opaque wrapping-key identifier. `key` is exactly 43 characters from
`A–Z a–z 0–9 - _`: unpadded base64url encoding of exactly 32 key bytes. Require
strict decoding and exact re-encoding equality; reject nonzero unused bits,
padding, embedded CR/LF, whitespace, other alphabets or incorrect length.
All IDs and decoded key material must be unique within the ring. Key order
does not select the active key; the authoritative database selects its ID.
Do not add account/environment IDs, counters, passwords or active-key metadata
to this file.

Reject malformed UTF-8, a BOM, unpaired JSON surrogate escapes, duplicate
decoded object members at any nesting level, unknown/case-altered fields,
unsupported versions, extra top-level values, trailing non-whitespace or
missing/invalid entries. Recognize equivalent valid JSON string escapes before
duplicate/name/value validation; do not allow escaped aliases to bypass it.
Read at most the limit plus one byte to detect excess, including growth while
reading; reject excess before unbounded allocation or decoding. Bound JSON
nesting to the three container levels used here (root object, keys array,
entry object) before recursive work. Object/array values where scalars are
required reject immediately.

Writers emit compact ASCII JSON in this member order:
`format`, `version`, `keys`; each entry emits `id`, `key`. Sort entries by ID
ascending, use literal validated strings, no optional whitespace/escapes, and
append exactly one LF. Readers may admit other JSON member/entry orders and
ordinary JSON whitespace within the same bounds; they never normalize or
rewrite an existing key file during startup. There is no signed JSON
canonicalization scheme. The checked two-entry writer fixture is described
by public byte patterns in the [vector receipt](key-envelope-vectors-v1.json);
its raw key-file bytes remain a private synthetic fixture.

Generate every production wrapping key and opaque identifier with the OS-backed
cryptographic random source. IDs must be unique in the retained ring and later
authoritative key metadata; collisions/failures stop the operation. Do not
derive key material from an ID, password, account or environment. Public test
patterns in the vector generator are never a production entropy source.

## Descriptor custody and lifecycle

The initial native target is the admitted local FreeBSD deployment. Unsupported
platform/filesystem custody must fail closed, rather than falling back to a
plain path read. OpenBSD ephemeral developer compatibility is unchanged.
First implementation must establish the filesystem's effective access boundary,
including any access-granting ACLs; mode bits alone do not qualify an ACL-bearing
deployment. This PR supplies no native filesystem qualification.

The operator supplies explicit paths through the later reviewed config contract.
Require an absolute, component-clean path: no NUL, `.`/`..`, empty components,
symlinks or implicit home/environment expansion. Walk from an opened root
directory, opening each single component relative to its parent's descriptor
with no-follow, directory and close-on-exec semantics. Ancestors must be owned
by root or the expected service UID, with no group/other write access or special
mode bits; the immediate key directory must be owned by the service UID with
mode exactly 0700. Admit the key file through that directory descriptor,
no-follow/close-on-exec/nonblocking, then inspect that **same open descriptor**.
Reject non-regular files, a different owner, mode other than 0600 (including
special bits), multiple hard links, oversized content or unavailable metadata.
The expected UID comes from the admitted service identity, not file contents.

Record device/inode, owner, mode, link count, size and modification/change
timestamps before and after the bounded descriptor read. Require unchanged
metadata and the final no-follow directory entry to name the inspected inode.
Revalidate walked directory edges before accepting the operation; rename or
substitution at an injected barrier rejects. Do not close and reopen by pathname
between inspection and reading. FreeBSD's
[open/openat contract](https://man.freebsd.org/cgi/man.cgi?query=open&sektion=2&format=html)
provides relative-descriptor/no-follow/exclusive primitives. `os.OpenRoot`
alone is insufficient: [Go documents](https://pkg.go.dev/os@go1.27.2#OpenRoot)
that its input directory may follow symbolic links. The implementation's narrow
BSD descriptor helper must be reviewed and tested; no x/sys module is admitted
by this document.

The key directory/file must be outside admitted database, backup, export and
one-time profile targets. Reject identical, nested or aliasing targets through
component ancestry and opened-object identity checks; a string-prefix comparison
alone is insufficient. Do not put key bytes in command arguments, ordinary
environment variables, stdout, logs or routine diagnostic artifacts.

Creation holds the approved environment/database ownership locks with the
writer stopped. Create the final file exclusively at mode 0600; validate its
descriptor, write the complete canonical ring, fsync the file and its parent,
then revalidate the admitted path before allowing any database write. Any
partial write, close/fsync failure or uncertain outcome stops provisioning and
retains an owner-only recovery classification. Never truncate/reuse an existing
file or automatically delete a partial/orphan key file to retry provisioning.
[FreeBSD fsync](https://man.freebsd.org/cgi/man.cgi?query=fsync&sektion=2&format=html)
is the required flush primitive; native tests must establish the actual filesystem
and error behavior, not claim power-loss proof from a process kill.

Rotation holds the same offline locks. Create and fsync a same-directory,
exclusive owner-only temporary ring containing all old keys plus the new key;
reject the retained-key cap before changing anything. Validate the current
target and temporary descriptors, atomically replace the old ring, fsync the
parent and revalidate the new final inode. Only then may the database perform
its separately reviewed atomic re-encryption/active-key change. A failure or
uncertain replacement leaves the database untouched and requires inspection;
after a database commit begins, an uncertain commit cannot be called rollback
or blindly retried. Both ring generations retain old key material. Startup
never removes old keys or consumes abandoned temporary files as authoritative.
Offline key retention/removal and backup recovery remain separate workflows.

## Encrypted-secret bytes

The database stores a binary envelope. JSON/base64 is not its storage encoding.
Version 1 has a **32-byte header** followed by the random-nonce AEAD payload.
Unsigned integers use big-endian byte order, with no padding or variable fields.

| Header offsets, inclusive | Bytes | Meaning |
| --- | --- | --- |
| 0–7 | 8 | ASCII `AERVSEC` followed by NUL (`4145525653454300`) |
| 8–9 | 2 | format version, uint16 = 1 |
| 10 | 1 | algorithm = 1: AES-256-GCM, random 96-bit nonce, 128-bit tag |
| 11 | 1 | admitted purpose code below |
| 12–27 | 16 | raw wrapping-key ID, decoded from its lowercase hex form |
| 28–31 | 4 | uint32 AEAD payload length, including nonce and tag |

Purpose codes: **1** IAM signing secret (including bootstrap); **2** STS signing
secret; **3** TLS CA private key; **4** TLS leaf private key; **5** pagination
HMAC key. Codes zero and 6–255 reject. These identify the already approved
secret classes, not additional AWS operations. Their precise plaintext codecs
and purpose-specific length/type/certificate validation belong in the initial
schema/runtime integration review before such a row is written or used.

The component accepts opaque plaintext of **1–16,384 bytes**. Payload bytes are
`nonce[12] || ciphertext[plaintext_length] || tag[16]`; payload length is
**29–16,412**, and full envelope length is **61–16,444**. Require the declared
payload length to equal exactly the available bytes. Validate all ranges and
header fields before key lookup/crypto; never allocate from an unchecked length.
Reject empty, truncated, over-limit or appended data, unknown magic/version/
algorithm/purpose and inconsistent external row metadata. Higher layers enforce
their reviewed plaintext codec before consuming authenticated bytes.

Use `aes.NewCipher` with a decoded 32-byte key and
[`cipher.NewGCMWithRandomNonce`](https://pkg.go.dev/crypto/cipher@go1.27.2#NewGCMWithRandomNonce).
Pass a nil nonce to Seal/Open; the wrapper generates/prepends the 12-byte nonce
and adds a 16-byte tag. It reports NonceSize 0 and Overhead 28. Do not accept an
operator/caller-provided encryption nonce or offer a production deterministic
mode. Associated data and output must not overlap; use fresh bounded output
storage. On an Open error return no plaintext, including partially written
destination data. Resolve only the indicated retained key ID; never guess keys,
fall back to plaintext/another algorithm or change versions implicitly.

## Canonical associated data and authority

AAD is exactly the following concatenation, **98 bytes**:

```text
ASCII("aervium/secret-aad/v1") || NUL          22 bytes
exact stored envelope header                  32 bytes
expected environment ID                       16 bytes
expected account ID (12 ASCII decimal digits)  12 bytes
expected immutable secret-record ID            16 bytes
```

Environment and secret-record IDs are independent nonzero opaque 16-byte random IDs,
rendered as 32 lowercase hex characters only where textual metadata is required.
They are immutable and never account/user/role names, paths or mutable policy
text. A secret-record ID belongs to one secret row; recreation allocates a fresh
ID, while key rotation preserves the existing record/environment/account IDs.
The later DDL must enforce this ownership, uniqueness and generation boundary.
Reject an unset/zero ID or a non-12-digit account before encryption/decryption.
Do not infer any expected context from untrusted envelope bytes. Obtain it from
the admitted environment and authoritative locked row/operation, validate it
and compare the expected purpose/key metadata before Open. The header binds
format, algorithm, purpose, wrapping-key ID and length into the authentication
tag. There is no locale-dependent conversion, delimiter escaping, implicit
Unicode normalization or ambiguous variable-length field.

Encryption authenticates this secret/context, not every authorization or policy
row. Database write authority and same-host root/writer compromise retain the
trusted boundary documented in the EDD. A key file has no environment field:
database identity and these AAD bindings must still establish correct context.

Provisioning and restore generate fresh wrapping-key material before any writes;
restored counters never grant new sealing capacity under an old retained key.
During restore, old source keys serve admitted decryption/backup recovery;
they cannot seal restored identity state. Normal restart still uses its admitted
active key and original durable counter.

Before each production Seal, consume one **confirmed durable** encryption-attempt
reservation for that wrapping key, under the EDD's separate bounded transaction
while account ownership is held. The cap is exactly **2^24 attempts**, shared
across all purposes/records using that key. Rollback, failed seal, process crash
and uncertain reservation commit do not reclaim capacity. Unconfirmed/exhausted
capacity forbids Seal; decrypt operations do not consume reservations. An in-memory
counter or caller's integer is not admission. The later schema/integration PR
must prevent unrestricted production Seal paths and prove counter ambiguity/crash
behavior before any product ciphertext write. This vector probe has no durable
counter and establishes no M2-KEY-003 qualification.

The Go wrapper returns bytes, not an error, from Seal. Its random source can
terminate the process on unrecoverable failure; do not promise a recoverable
entropy error or replace the nonce generator to make a test deterministic.
Use injected pre/post-seal barriers and isolated failure processes for the later
fault tests. Committed reservations survive such failures; identity state and
credential delivery still obey the EDD's confirmed-commit rule. Internal defect
panics must never dump key/plaintext-bearing arguments into public diagnostics.

## Checked vectors and remaining tests

[The receipt](key-envelope-vectors-v1.json) contains seven public-pattern synthetic
fixtures: the five purposes, one-byte plaintext and 16-KiB plaintext. It records
header/AAD, nonce, ciphertext/tag or full-data hashes, canonical two-key writer
hash, exact standalone generator/oracle source and provenance. No production
secret/private key is used. Fixed nonces exist only in the standalone vector
generator's ordinary GCM calculation; the random-nonce wrapper Open verifies
those bytes. Production-wrapper random-nonce Seal/Open round trips also pass.

Go 1.27.2 passes 105 observations: golden open, seven context/header binding
changes, wrong key material, five payload mutations and random-nonce round trip
for each fixture. Independently reconstructed Python bytes and the host's
OpenSSL 3.6.3 EVP AES-GCM agree on all seven ciphertexts/tags, headers, AAD and
hashes, and on canonical key-file serialization. The existing host library is
only a vector oracle; it is not added to product/CI dependencies or claimed as
the native FreeBSD library. Ordinary test keys/nonces must never escape into a
running service. This checks byte arithmetic and cryptographic interoperability,
not a product parser, file ownership, provisioning or counter implementation.

The component implementation must add focused positive/negative parser tests
for every grammar/length/type boundary, duplicate fields/IDs/material (including
escaped aliases), header mismatch/unknown fields, each purpose/context binding
and redacted errors. Native FreeBSD tests must cover every descriptor/ownership/
mode/symlink/special-file/alias/substitution/flush barrier and cleanup, with
processes/listeners removed before reporting success. Extend the reviewed fuzz
inventory when the real bounded parsers exist. TDD M2-KEY-001/002 remain open
until these checks and integration evidence exist; this does not close their
dump/WAL/log exclusion, startup or M2-KEY-003 requirements.

Only v1 reading/writing is proposed. Unknown versions reject before listeners
bind; no automatic migration/down-conversion or old-format fallback is permitted.
Changing this contract requires a reviewed new version and compatibility/
migration declaration. Config/CLI, DDL, typed payloads and authenticated backup
manifest versions remain unassigned/unadmitted here. AWS comparison and native
AMD64 measured performance remain deferred; no M1/M2 release gate closes.
