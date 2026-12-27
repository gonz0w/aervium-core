# Same-live-lease full catalog collection source

Refs [Core #316](https://github.com/gonz0w/aervium-core/issues/316). This is the
source enabler for proving the real install → provision → API/Console use →
restart story. It is not another acceptance gate or a claim of usable native
installation. The story remains open while required checks/publication are held.

`tools/catalog-collection.py` is a fixed internal stage of the existing
catalog-builder/campaign custody. There is no standalone CLI, new supervisor,
caller SQL/path/profile/role/limit selection or serialized live-handoff token.
Standalone preparation retains its existing teardown behavior. The collection
stage receives the original QEMU object, private setup configuration/key and
preparation dictionary while that same custody and guest are still live.

The stage checks source/artifact bindings, explicitly prepares the disposable
fixture using the existing fixed DDL, and joins its one original foreground
setup server and administrative connections. Setup retains the shell's original
child and one-shot stop/wait; it never recovers authority from a PID file or a
process-name search. It creates only the fixed qualification identities, database,
schema and paths. These are not product credentials or hidden product install.
No state/signing/wrapping/TLS key or Aervium service is provisioned here.

The full controller/owner/observer/worker binaries and bundle are installed only
at their fixed qualification paths. Static seed metadata is captured from the
same stopped installation. `pwd.db` receives metadata-only stat, never content
reading, hashing or copying. The full Go controller retains responsibility for
actual native source/identity/ACL/filesystem/process admission; a JSON seed
does not confer custody. Source build receipts remain distinct from qualified
native profile expectations.

After a fresh package audit and unchanged inventory, setup authentication is
revoked before installing a new collection-only key. The same final owned admin
invocation empties the sole authorized-key source, validates the fixed effective
sshd configuration and confirms that source is empty before installing the
restricted entry and reloading. Its literal forced command selects the
full controller through the admitted base-env prefix. Password/interactive/
hostbased/CA/alternate-key commands, PTY, forwarding, user rc and user environment
are disabled for the disposable entry. The original setup key must positively
fail with the fixed public-key denial category (exit 255 alone is insufficient),
and its owned local copy is discarded after that transport
joins. Collection uses the original instance host-key record with strict checking;
it does not use keyscan or accept-new. All key/config cleanup belongs to the
existing outer custody and occurs only after its confirmed joins.

Before key transition, fixed postsetup comparisons recheck all six reviewed
PostgreSQL tools and nineteen linked libraries, the staged four entries, base
env, sshd, its authentication and session helpers, login shell, ELF loader,
bundle and seed against independent receipt/artifact size and digest
expectations. The six entry-chain expectations have fixed paths and require independent source-receipt binding; no values are
invented while the accepted profile is absent.
Matching package inventory is not substituted for those byte comparisons. Root
groups other than exactly `[0]` refuse; no observation is silently normalized
into the required entry identity. Fixed disposable setup first checks root's
existing UID/primary GID are zero, then clears its supplementary memberships
for the new collection login. The live setup session is unchanged; refreshed
registry custody and actual new-login kernel observations still must match.
This implements the already-adopted LC03 root profile, using the reviewed
[FreeBSD pw secondary-group semantics](https://github.com/freebsd/freebsd-src/blob/893c7c99b60dd500a1ad30de667713e2400de15a/usr.sbin/pw/pw.8#L415-L425).
No host account or real system is changed by this source checkpoint.

One original thirty-second collection deadline is captured before the fixed SSH
channel starts. Exactly one six-field `fixture_admit` frame and clean stdin EOF
must complete within the original first second. Neither delayed Start, input,
response, source revalidation nor cleanup gets a replacement operation wall.
Admission serialization captures wall time before sampling the remaining
monotonic budget, so public fixture-ID generation cannot extend the guest wall.
Runtime then migrator produce two ordered canonical candidate envelopes. The
unchanged BU combined output bound is 8 MiB: two individual maximum-size slices
plus envelope overhead may exceed it and must fail, rather than silently raising
the admitted bound. Both candidate payloads remain in original private command
output; the receipt carries only sizes/digests and provisional status. The host
checks framing/canonical bytes/profile/digest. Full family semantics are checked
by the pinned controller's existing `catalogscope.ValidateFull`; no matching
candidate becomes an installed runtime baseline automatically.

Current independent full entry/FD/SSH-chain acceptance is deliberately absent.
`load()` refuses before even artifact/Git/VM/key acquisition. A caller-supplied
file, historical stopped receipt, current observation or fabricated success
flag cannot supply that expectation. A future reviewed source adoption must bind
the actual entry/worker build receipts and independent native profile. The
current signed candidate is obtained from Git, avoiding a source self-hash cycle.
The accepted installed-catalog baseline remains null and durable activation false.

The [installed entry review](M2-installed-entry-review-2026-12-27.md) covers
public login checks, SSH configuration failures and remaining measurement gaps.
Focused `tools/tests/test_catalog_collection.py` checks use public metadata and
intercept guest operations. They exercise missing-profile refusal before
effects, original handle/config identity, fixed setup lifecycle, canonical
candidate envelopes, ordered key transition, original channel deadlines and
withholding after setup/revocation/channel/late failures. No key bytes are
generated or parsed. Local shell predicates use a temporary invented account
file and fake stat and SSH configuration output. No SSH, VM or SQL runs. Existing
builder interception tests separately exercise actual nonblocking-loop source.

Once independent native profile adoption and the external containment/execution
holds are resolved, this fixed source path can prepare and collect a complete
catalog on one owned guest and publish provisional results only after positive
outer teardown. Real entry/FD/loader/socket behavior, two-install equality,
resources and actual product install/provision/start/restart/SDK/Console/browser
qualification remain unrun. No prior one-use diagnostic or C0 run is repeated;
cancelled comments/automation and historical evidence remain untouched.
