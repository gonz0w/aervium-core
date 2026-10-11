# M2 retained registry and helper source custody

Tracks [Core #96](https://github.com/gonz0w/aervium-core/issues/96) under the
[admitted local identity v1 contract](../milestones/M2-bootstrap-control-plane/local-identity-contract-v1.md).
`keycustody.OpenIdentitySources` retains read-only no-follow, close-on-exec,
nonblocking descriptors and every walked ancestor for the four fixed public
sources `/etc/passwd`, `/etc/group`, `/etc/nsswitch.conf`, `/etc/pwd.db` and fixed
`/usr/bin/getent`. No operator path override or account-name option is added.
Only FreeBSD 15.1/amd64 is supported; other platforms return a fixed unsupported
error, with no pathname/environment/lookup fallback. No runtime command imports
this isolated component.

Registry leaves are root/GID 0, exactly 0644, single-link regular files. Text is
bounded at 1 MiB and parsed through the admitted portable inventory grammar.
The 1–8 MiB public password database is retained for metadata stability and is
never read, copied, hashed or interpreted. The root/GID 0 helper is exactly
0555, single-link regular and 1–8 MiB; its bounded bytes produce a detached
SHA-256 digest. No executable is invoked or privileged password file opened.
Safe root-owned ancestors and the existing local ZFS/conservative three-ACE or
ACL-disabled UFS policies are reused. Public file ACLs additionally prohibit
non-owner execute; helper ACLs permit metadata/read/execute without mutation.

Construction compares each pre-open entry to its descriptor, reads the three
text sources and helper digest, then revalidates all descriptors, metadata,
ACLs, filesystem identities and walked edges. `Inventory`, `HelperSHA256` and
`Revalidate` check the entire retained set again. A failure invalidates the
shared lifetime and attempts every close exactly once, returns fixed redacted
errors and admits no reuse/repair/retry. `Close` ends the lifetime; successful
repeat close returns nil. A failed close is cached: repeated/copied/concurrent
closes return the same fixed `ErrIdentitySources` without touching descriptors.
Automatic invalidation caches its release failure too; its result is rejected,
and a later `Close` reports whether release was confirmed. Failed unpublished
construction returns the distinct fixed private cleanup error
`identity source custody release unconfirmed`, never a handle. The future
private owner must classify that outcome as shutdown required. Value copies
share one mutex-protected private state, so a copy cannot keep descriptors usable after close
or double-close/reuse them. Detached inventory value replacement cannot
change the privately retained parsed snapshot. Pointer and value formatting
redact source metadata. These are cooperating-root checks, not an atomic
snapshot or protection against a compromised root installer.

| Test | Coverage |
| --- | --- |
| `TestIdentitySourceACLProfile` | Public file/helper permissions, execute distinction, every non-owner mutation class and unknown/extended/named/inheriting ACL rejection |
| `TestNativeIdentitySources` | Retained read-only/CLOEXEC/nonblocking flags, exact digest, pwd.db offset zero, immutable detached inventory, formatting, nil/zero/closed handles, copied lifetime and all-FD cleanup even after a close failure |
| `TestNativeIdentitySourceRejections` | Every source's missing/owner/GID/mode/special/type/FIFO/symlink/hardlink/size/ACL failures; malformed public/NSS bytes and unsafe ancestor/path walks |
| `TestNativeIdentitySourceSubstitution` | Five sources at before-open/read/after-read/retained barriers, ancestor edge, changed bytes/mode/ACL and externally closed descriptor; failure invalidates all subsequent results |
| `TestNativeIdentitySourceLifetimeCleanup` | 100 successful/concurrent copied lifetimes and 100 partial failures under FD limit 64; no descriptor exhaustion, reuse or duplicate close |
| `TestNativeIdentitySourceTerminalCleanup` | Real close errors at every leaf/ancestor position through explicit close, revalidation and unpublished construction; all other closes attempted, cached copied/concurrent failure and unrelated FD reuse protection |
| `TestNativeIdentitySourcePartialCleanup` | Failed cleanup before each source, including the first source's ancestor-only lifetime; no published handle and every acquired descriptor released |
| `TestNativeIdentitySourceAccessorCleanup` | Inventory/digest invalidation preserves close failure and suppresses results |
| `TestNativeIdentitySourceFailedCleanupCycles` | 100 failed constructor cleanup cycles under FD limit 64; no exhaustion or false release success |
| `TestNativeIdentitySourceReaders` / `TestNativeIdentitySourceReaderChild` | Actual numeric non-root writer/migrator capture and exact policy with synthetic inventories; sources readable, all source writes denied and all child exits confirmed |
| `TestNativeIdentitySourceSizeBoundaries` | Exact 1 MiB public text and 8 MiB pwd.db/helper limits; sparse binary fixture remains metadata-only for pwd.db |
| `TestNativeIdentitySourceRejectedFilesystem` | Explicit native UFS ACL-enabled, tmpfs and nullfs rejection phases |
| `TestUnsupportedIdentitySources` | No other-platform opening, inventory, digest or lifetime result |

The [original native receipt](M2-registry-custody-native-receipt-2026-10-10.json)
retains its historical sources and limitations. Its test explicitly expected
repeat close to succeed after an earlier failure; it does not prove the corrected
sticky failure behavior. [The cleanup correction](M2-source-terminal-cleanup.md)
tracks #163 with its own exact source/binary and native receipt.
Native fixtures use disposable root-owned public files and synthetic numeric
process credentials; they do not alter/enumerate the installed or personal
account/NSS registries. Focused development precedes one full security-sensitive
local/CI checkpoint. The existing thirteen Core fuzz targets remain unchanged;
this component introduces no new parser. Native concurrent cases use the normal
CGO-disabled binary, without native Go race instrumentation.

## Remaining admission

This source-only handle returns detached inventories and a digest. It does not
prove installed identity/config/credentials/libc agreement or grant startup,
peer-role or durable action authority. Actual fixed installed getent/libc/loader
package/build/license/advisory qualification and integration with the
[private bounded executor](M2-helper-executor-components.md) remain open. Its
synthetic process/cleanup evidence does not establish installed helper use. The eventual full identity
handle must bind/recheck actual kernel credentials and source custody around
admission, target checks, locks, DB connections and every later action, invalidating
readiness and draining while retaining the environment lock on failure.

Complete M2-ID-003/004, M2-CONFIG-002/OWN-001, target/storage separation, ownership
locks, schema/payloads and durable startup remain open. No installer, source
repair/reload, helper execution, listener, database action or privilege-changing
product code is added. Existing key/config receipts retain their original
qualified sources and are not rewritten. AWS and measured AMD64 performance
remain deferred; cross-builds do not qualify another native deployment.
