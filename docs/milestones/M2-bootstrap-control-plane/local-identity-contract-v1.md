# M2 local identity and group contract v1

Status: Admitted, 2026-10-10, through maintainer merge of
[Core #91](https://github.com/gonz0w/aervium-core/pull/91), revision
`6b4bfe23ca89a79a1377cf1c8d670a982a3fe8c0`. Tracks
[Core #90](https://github.com/gonz0w/aervium-core/issues/90). Refines the admitted
[configuration/target contract](config-target-contract-v1.md), especially
M2-CONFIG-002 and M2-OWN-001. This document specifies the admitted local-only
lookup boundary and contains no native acceptance claim. The
[isolated portable components](../../testing/M2-local-identity-components.md)
implement byte/policy/supplied-observation comparisons.
[Isolated native kernel capture](../../testing/M2-kernel-credential-components.md)
adds detached process observations only.
[Retained registry/helper source custody](../../testing/M2-registry-custody-components.md)
adds isolated descriptor lifetimes. The
[private bounded helper executor](../../testing/M2-helper-executor-components.md)
adds synthetic process/cleanup evidence. [Installed helper qualification](../../testing/M2-installed-helper-qualification.md)
adds separate dated libc comparison evidence; full identity admission remains open. Admission permits
isolated native components too. Product integration still
requires native qualification and retained custody/ownership guards.

## Decision and source basis

Keep the durable runtime CGO-disabled. Propose the FreeBSD base utility
`/usr/bin/getent` as a bounded, non-root libc observation, compared against
complete public account/group text inventories. Never use a single successful
lookup or a caller-supplied name/group list as installation authority. Names are
derived from installed entries selected by the root-custodied config UIDs;
there is no new config field, account-name override, shell command or role flag.

The pinned Go 1.27.2 sources select text-file lookups without CGO, return the
first matching entry, and cache `Current`. Supplementary-group scanning does
not enumerate primary-group users. These are useful general-purpose APIs, but
do not establish this deployment's complete membership and libc agreement.
See [lookup selection](https://github.com/golang/go/blob/go1.27.2/src/os/user/lookup_unix.go),
[cached lookup](https://github.com/golang/go/blob/go1.27.2/src/os/user/lookup.go)
and [group scan](https://github.com/golang/go/blob/go1.27.2/src/os/user/listgroups_unix.go).

FreeBSD's files backend reads the public password database for a non-root
effective UID; enumeration and keyed lookup use different database keys.
`getent` offers passwd/group enumeration and name/number queries. Enumeration
can finish with exit zero after a libc lookup returns no entry, so exit zero
alone is insufficient: compare the complete text inventory and targeted lookup
results. NSS dispatch also loads configured modules; restricting only the two
identity lines would leave other module loading outside this profile. The
source snapshot below supports the proposal, not an installed-binary claim.

| Reviewed source at FreeBSD commit `e38a7085f3a8ecd317c947591fe42b5ca9ab317b` | SHA-256 |
| --- | --- |
| [usr.bin/getent/getent.c](https://github.com/freebsd/freebsd-src/blob/e38a7085f3a8ecd317c947591fe42b5ca9ab317b/usr.bin/getent/getent.c) | `35136693b4c1cad7e9dc14a925907ceb0a6305ac4f52bd1685d5a66b47c991c4` |
| [lib/libc/gen/getpwent.c](https://github.com/freebsd/freebsd-src/blob/e38a7085f3a8ecd317c947591fe42b5ca9ab317b/lib/libc/gen/getpwent.c) | `0da7ebc890d76644bcf82fe791693db59623b65a9d759a39df4d60a99d74127f` |
| [lib/libc/gen/getgrent.c](https://github.com/freebsd/freebsd-src/blob/e38a7085f3a8ecd317c947591fe42b5ca9ab317b/lib/libc/gen/getgrent.c) | `54845e9f7c7b54e35696c803452f299faa2d1ad74790059238c44a49e03f0dd9` |
| [lib/libc/net/nsdispatch.c](https://github.com/freebsd/freebsd-src/blob/e38a7085f3a8ecd317c947591fe42b5ca9ab317b/lib/libc/net/nsdispatch.c) | `cdf0c9840abb0987073ba46a8b76e26b3c634108e7c46b6a5ee577e5cbd2f87a` |

The reviewed files carry BSD-2-Clause notices. FreeBSD maintains the utility and
libc in base; they require no Go module, ports package, Linux service or custom
native shim. This adds a process/loader boundary and must be qualified on the
selected patched FreeBSD/amd64 deployment. Capture installed executable/libc/
loader hashes, base package/build provenance, licenses and current FreeBSD
security-advisory disposition in that receipt. This source snapshot does not
prove correspondence with the previously qualified 15.1-RELEASE-p4 packages.
Base updates require refreshed source/installed-package review and native
evidence before use. Removing this dependency disables durable admission until
an alternative lookup backend is separately reviewed; there is no text-only,
CGO or remote-directory fallback. Other-platform developer builds retain their
existing behavior and cannot claim this durable profile.

## Complete bounded public inventories

Inspect `/etc/passwd`, `/etc/group`, `/etc/nsswitch.conf` and `/etc/pwd.db` on
retained no-follow, close-on-exec, nonblocking descriptors. They are root-owned,
GID 0, exactly 0644, single-link regular files; their ancestors are root-owned
without special bits or group/other mutation. Use the admitted local ZFS or
ACL-disabled UFS profiles. Public file ACLs permit only non-owner metadata/read,
with no execute/mutation, using the conservative three ordered ALLOW entries;
unknown/named/inheriting ACLs reject. Keep the password database descriptor for
metadata/edge stability, without interpreting or copying its binary contents.
Its size is 1–8,388,608 bytes. Never open `master.passwd` or `spwd.db`.

Each public text file is 1–1,048,576 bytes, with at most 4,096 physical lines and
16,384 bytes per line including LF. Require a final LF, valid UTF-8, and no BOM,
NUL, CR or other control byte except HT in comments/NSS whitespace. Passwd and
group data lines have no whitespace trimming, escaping or continuation. Empty
lines and lines beginning with `#` are allowed in text files and ignored.
Every other line must parse; never silently skip malformed rows. Bound reads
at the byte cap plus one. These caps are admission limits for this local lab,
not a replacement for general FreeBSD account-file syntax.

Passwd rows have exactly seven colon-separated fields: name, public password,
UID, primary GID, GECOS, home, shell. Require public password `*`; no password
hash or privileged credential field is admitted. GECOS/home/shell are bounded
UTF-8 text without delimiters/control bytes; they are compared for libc
consistency, never interpreted, executed or used as paths. Group rows have
exactly four fields: name, password, GID, comma-separated members. Group
password is empty or `*`; an empty member field is allowed. Nonempty lists
contain nonempty, distinct account names that exist in the passwd inventory.

All inventory names match `[A-Za-z_][A-Za-z0-9_.-]{0,31}`. Reject `+`/`-`
compat entries, whitespace, delimiters and numeric-name ambiguity. All UID/GID
tokens are canonical unsigned decimal, no leading zeros except `0`, in
0–2,147,483,647. Config-selected IDs still must be nonzero. Names are globally
unique within each inventory. Selected writer/migrator/postgres UIDs and every
group GID used by those accounts must each identify exactly one row. Unrelated
UID/GID aliases may remain, including the base root/toor UID alias; they cannot
alias a protected ID or member. Do not mistake global UID uniqueness for a
requirement satisfied by a stock FreeBSD installation.

NSS text has exactly one explicit `passwd: files` and `group: files` mapping.
Parse all non-comment lines as a lowercase database name matching
`[a-z][a-z0-9_]*`, one colon, and one or more whitespace-separated source tokens.
Only `files` and `dns` source tokens are allowed anywhere; the two identity
mappings permit exactly `files`. Database names must be unique. ASCII space/HT
and `#` trailing comments are allowed; continuations, action brackets, remote/
compat/cache/custom modules, missing mappings and any other syntax reject.
This intentionally narrows the whole NSS profile to avoid loading third-party
modules through unrelated mappings. Other databases retain their allowed
local/DNS mappings; identity lookup has no remote/cache fallback.

## Account and group policy

Resolve the three configured UIDs to three distinct local names. Derive each
account's private primary group from the inventory: nonzero, unique by GID,
distinct from the other two private groups and from operator/socket GIDs. The
effective member set of a group is the union of explicit member names and
every passwd row with that primary GID. Require each private primary group's
effective members to be exactly its associated account.

Require the operator group's effective members to be exactly writer and
migrator. Require the socket group's effective members to be exactly writer,
migrator and postgres. Both groups are unique by configured GID. This specifies
the socket inventory left open by the earlier contract; socket membership
still grants no database-role authority. No root, alias or unrelated user can
join through an explicit member list or a primary GID. Writer/migrator installed
group sets must be exactly their own private primary group plus operator and
socket. Postgres's set must be exactly its private primary group plus socket.
Reject extra groups, including wheel/root, rather than accepting a subset.
Shared control readability grants the migrator no writer-private key/profile
access. These installation constraints are admitted; native deployment
qualification remains open.

At an eventual non-root action boundary, use the fixed writer identity for
start/status and approved writer actions, and fixed migrator identity only for
reviewed offline actions. The [operator v1 amendment](operator-contract-v1.md)
assigns first-account provision to the existing trusted offline root installer;
this non-root owner does not qualify that separate original root entry or its
administrator binding. The [fixed installer amendment](installer-binding-v1.md)
selects original root-to-existing-postgres separately; metadata comparisons cannot
manufacture native identity ownership. Migrator exclusion and installed groups remain
unchanged. There is no user-selected role switch. Read kernel real/effective/saved UID and
GID, `issetugid`, and supplementary groups before and after inventory/lookup
admission. All three UIDs equal the selected non-root config UID; all three GIDs
equal its installed private primary GID; `issetugid` is false. Require both
snapshots to agree. Normalize the primary-plus-supplementary group set and
require exact agreement with the installed policy; reject out-of-range IDs and
errors. A primary GID also appearing in supplementary groups is ordinary set
duplication, not extra authority. No setuid/setgid, privilege restoration,
credential repair or credential-changing product code is supported.

## Libc observation, custody and lifetime

Inspect the fixed `/usr/bin/getent` executable through root-owned safe
ancestors: root/GID 0, exactly 0555, single-link regular, 1–8,388,608 bytes, no setuid/setgid or
non-owner mutation ACLs. Require the same admitted local filesystem profiles;
public executable ACLs permit non-owner metadata/read/execute only. Record its
identity and digest and revalidate descriptor/edges before and after each
execution. Root's installed base libraries/loader are part of the trusted host
boundary. No runtime helper search, replacement executable, package installer,
alternate root or arbitrary command is admitted.

Before any helper invocation, reject root, taint or real/effective/saved UID
disagreement against the selected admitted UID; then bind all GIDs/groups to the
parsed installed policy. Invoke the absolute executable directly through Go's
standard-library process API, without a shell, as the already-checked non-root identity. Use working
directory `/`, nil stdin, and exactly `LC_ALL=C` as environment. No inherited
HOME/PATH/loader/NSS/PG variables, extra FDs or credentials override. All retained
descriptors are close-on-exec. Sequentially run `getent passwd` and `getent group`,
then separate UID/name lookups for the three protected accounts and separate
GID/name lookups for the five protected groups (three private and two shared).
Arguments are fixed database words or already-validated canonical IDs/names;
no config bytes or secrets become command syntax.

Use one cancellation-aware five-second dependency budget for the entire
observation sequence, not a fresh budget per child. Each stdout is bounded at
1,048,576 bytes, each stderr at 4,096 bytes; exceeding either cap immediately
cancels, kills and reaps that child before returning failure.
Keep termination and pipe-reader cleanup inside the same deadline; an
unconfirmed reap/cleanup admits no subsequent operation or reusable custody
handle and requires process shutdown. Parse stdout only after confirmed successful exit; suppress all raw output/errors,
including stderr on success. Require empty stderr. Cancellation, timeout,
signal, nonzero/unknown exit, spawn/read/wait error or uncertain cleanup rejects
admission. A failure cannot launch another child or leave a pipe reader/process
behind. Bound concurrent helper children to one. Do not use unbounded `Output`
or `CombinedOutput` capture.

Passwd observations use the same seven-field data-row grammar. Group
observations use four fields when members exist; the reviewed `getent` prints
only three fields for an empty member list. Admit that exact helper-only form
as an empty fourth field; text group files still require four fields. No
comments/blank observation rows are allowed. Enumerations must match the
complete text inventories, independent of row/member order. Compare
all fields, not only selected IDs. Each keyed lookup must produce exactly one
row matching its selected inventory entry. A missing, truncated, stale or
divergent database result rejects even when the command exits zero. Compare
group members as sets after rejecting duplicates. Revalidate every retained
file/helper descriptor, metadata, ACL, FS and walked edge plus kernel credentials
after the complete sequence. Only then may a live custody handle expose the
derived selected name for the later `peer:<name>` session check; a detached
parser result or supplied snapshot cannot authorize startup.

Retain source/ancestor/helper descriptors through target admission, environment
locking, database checks and operation/service lifetime. Revalidate before each
later admission/write and new DB connection, without rerunning the complete
helper inventory on every request. Any changed source/edge/credentials invalidates
the handle, cancels new work/readiness and drains/stops while retaining the
environment lock. Successful close/release ends its authority. Root account/
group/NSS/base changes require stopped application and PostgreSQL processes,
the existing environment lock and fresh admission/qualification as applicable;
no live registry repair/reload/retry is supported. Restart PostgreSQL too so
cached NSS state cannot carry an earlier lookup policy into the new deployment.
This is cooperation with a trusted root installer, not protection from root
compromise or an atomic snapshot of an actively edited registry.

## Qualification before product use

The [private lifetime-owner refinement](live-identity-owner-v1.md) was admitted
through [Core #158](https://github.com/gonz0w/aervium-core/pull/158), merge
`4b704fd4280a39613b04d01288544e796f195a6e`, under implementation gate #106.
It resolves package ownership, terminal cleanup and the #107 retained-config/key
composition boundary. Its pure observation-plan methods have
[isolated component coverage](../../testing/M2-local-identity-components.md#observation-plan-boundary-follow-up);
native owner implementation and qualification remain open.

| Planned case | Required evidence |
| --- | --- |
| M2-ID-001 | Byte/record/line caps, exact public/NSS grammar and helper-only empty-group form, unknown/control/compat syntax, malformed and duplicate rows, protected aliases, root/toor positive control; isolated portable policy only |
| M2-ID-002 | Exact union of primary and supplementary membership; hidden unrelated primary-group member, dangling/duplicate members, extra privileged group, mismatched private/shared groups, missing protected UID/GID; M2-CONFIG-002 |
| M2-ID-003 | Actual non-root writer/migrator credentials and libc UID/name/group observations on the selected patched FreeBSD build; real/effective/saved mismatch and taint rejection, stale pwd.db/text divergence, zero-exit truncation, NSS profile rejection; M2-CONFIG-002/M2-OPS-001 |
| M2-ID-004 | Root/ACL/FS custody, helper/source/ancestor substitution at deterministic barriers, output/stderr caps, deadline/cancel/nonzero/signal/failed wait, exact child/FD cleanup, closed/invalidated handle; M2-KEY-002/M2-OWN-001/M2-OPS-002 |

Use synthetic disposable accounts/groups only inside the isolated VM; do not
enumerate personal host accounts or alter host NSS. Preserve failed attempts
and source/binary/package/kernel/test-inventory provenance. Receipt output
contains fixed case IDs/counts and digests, never account inventories, password
fields, raw helper output or command/environment captures. Tests must show both
positive writer/migrator admission and each rejection, and verify all children,
listeners, fixtures and VM overlays are removed before declaring acceptance.
Native package/build/license and helper termination evidence is a prerequisite
to product use, not something this source review has already satisfied.

No schema action, process identity component, account installer, public API,
database connection or production guard is delivered by this design. Full
M2-CONFIG-002/OWN-001 and first-slice acceptance remain open. AWS reference,
dedicated AMD64 performance and M1/C1/C2 gates retain their separate status.
Design-only checks use foundation/link/lint/secret verification; native process/
identity implementations retain the full security-sensitive lane.

## Approved original-root installer observation source amendment

The [2026-10-22 amendment](service-installer-source-v1.md) permits only the original
root installer's retained fixed18 read-only lookup sequence before key/profile
publication, under one5-second sequence and unchanged source/output/child/join
limits. Runtime writer/migrator admission remains non-root. Detached UID/GID
metadata never grants writer admission; live helper/account/security execution
is not authorized by this source amendment. Native qualification remains open.
