# M2 isolated configuration and lexical target component

Scope: [admitted v1 contract](../milestones/M2-bootstrap-control-plane/config-target-contract-v1.md),
maintainer-merged [Core #85](https://github.com/gonz0w/aervium-core/pull/85) at
`ae1b3897ac85495a080d229c62f785640d1751bc`. Implementation tracking:
[Core #86](https://github.com/gonz0w/aervium-core/issues/86).

`internal/durableconfig` accepts bounded bytes or an already supplied reader.
It opens no path, changes no environment, creates no files and connects to no
database. The [offline bootstrap checker](../getting-started.md#check-bootstrap-inputs)
combines the parser with provisioning request and optional public inventory
checks. Only the developer checker requests field hints. The operator parser
retains the same generic error on rejection. Deployment values
are expectations for later admission, not authoritative state or custody proof.

## Implemented assertions

| Test | Contract subset |
| --- | --- |
| `TestExampleAndDetachedValues`, `TestZeroAndNilConfig` | Exact public synthetic values, eight ordered anchors and fixed control filenames; detached copies cannot change an admitted config; nil/zero values reject; ordinary formatting redacts account/database/path metadata |
| `TestExactMembersAndTypes` | Every required root/nested member; missing, unknown, case-folded and duplicate names (including escaped aliases); valid escaped names; null, boolean, array and nested/wrong scalar types |
| `TestIntegerTokensAndBounds` | All integer minima/maxima and adjacent failures; no sign, fraction, exponent, quoted number, leading zero or overflow; three distinct UIDs, two distinct GIDs and distinct listener ports; UID/GID cross-equality allowed |
| `TestScalarAndPathGrammar` | Account/database name grammar, zero-digit account, ASCII operator paths, component/socket/path byte bounds, no expansion/NUL/dot/empty/trailing components; root-derived key parent rejects |
| `TestByteSyntaxAndSize`, `TestBoundedReader` | Malformed UTF-8/BOM/surrogate/escape/syntax, extra values, exact 16-KiB bound including whitespace, reformatted input; reader growth stops at bound+1 and reader errors yield only a fixed error without partial values |
| `TestEveryTargetPair` | All 28 anchor pairs reject equality and nesting in both directions; prefix siblings and shared ancestors remain valid; key-parent derivation participates in every pair |
| `TestEnvironment` | Supplied snapshot rejects every case-sensitive `PG` prefix, including unknown/empty/bare entries; unrelated values and lowercase names do not select database parameters |
| `FuzzConfig` | Bounded synthetic arbitrary-byte admission, fixed rejection/no partial config, byte/stream parity, stable values, fixed filenames and an independent component-list ancestry oracle |

Parsing uses exact decoded names and unsigned number tokens with no recursive
value decoding. All admitted decoded strings are ASCII; Unicode replacement of
an unpaired surrogate cannot satisfy any field/value grammar. Valid ASCII JSON
escapes and alternate field order/whitespace remain accepted without rewriting.
Only parsed configurations carry private admission state; exported snapshots
have no constructor or mutation path back into that state. Fixed errors do not
wrap raw reader/parser errors. Explicitly retrieved snapshots contain host
metadata and must remain private in deployment evidence.

The supplied environment check must eventually run at the command boundary
before driver construction. Its isolated tests do not establish that a future
driver ignores HOME/service/password-file discovery. Fixed DB roles, loopback
hosts, connection/deadline caps and connection construction remain in the
admitted contract; unsupported overrides are rejected as unknown fields.

## Verification and remaining gates

For focused iteration:

```sh
sh tools/go.sh test ./internal/durableconfig -count=1
```

The final security-sensitive candidate runs foundation checks and
`make go-quality`: static/security checks, all package tests/race tests, eleven
bounded Core fuzz targets and BSD cross-builds. The
[fuzz inventory](release-fuzz.md) adds this target without changing historical
M1 receipts. A 30-second run does not establish extended-fuzz acceptance.

This supplies the portable grammar/environment portion of M2-CONFIG-001 and
lexical portion of M2-TARGET-001. It does not close either whole acceptance ID.
The [read-only native config component](M2-control-custody-components.md) adds
descriptor/ACL/owner/mode/GID checks under M2-CONFIG-002. Installed UID/group and
lifetime custody integration, inode/hard-link/mount/edge separation and missing-file parent
authority (remaining M2-TARGET-001), metadata-only PGDATA and actual cluster
storage binding (M2-TARGET-002), environment flock/session guards (M2-OWN-001/002)
remain open. Derived control filenames are spellings only; their full native
path limits and custody must be checked at native admission. Root key parents
reject because they would contain every other anchor.

No config writer, installer, DDL, provisioning, durable listener or new dependency
is present. Previous FreeBSD key-reader receipts do not qualify this new control
custody profile. M1/C1/C2 and M2 first-slice acceptance remain open; AWS and
measured AMD64 performance remain deferred. No manual environment setup is
required to review this component.
