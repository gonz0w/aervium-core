# Sustained owner and installer publication source amendment

The user explicitly approved both source-design amendments on 2026-10-22.
This adopts their implementation sequence alongside native qualification under
Core #106/#107; it does not declare those acceptance gates complete. Refs
[Core #111](https://github.com/gonz0w/aervium-core/issues/111),
[#112](https://github.com/gonz0w/aervium-core/issues/112) and
[#114](https://github.com/gonz0w/aervium-core/issues/114).

## Same original service custody

The fixed private restart constructor loads the installed account, complete
state/audit/endpoint snapshot, wrapping key and private material, and independently
confirms persisted time using its original writer owner. Only then can it promote
the same worker and all three existing connections; there is no reconnect or
replacement of credentials, sources, keys, environment/session locks or clock.
The [fixed worker protocol5](service-worker-source-v1.md) coordinates both sides.
The fourth connection slot remains reserved.

Startup retains the original at-most60-second bound and64-check accounting.
Each later operation captures at most5 seconds, original service remaining time
and any earlier request deadline. Exactly sequential positive joined epochs may
reset operation accounting. Idle has no SQL deadline/authority. Failed, expired,
partial or uncertain work cannot create another epoch or borrow a cleanup bound.
Request cancellation is checked at fixed boundaries; the in-flight operation
remains bounded by its captured epoch and cannot obtain a replacement context.
The same stable context and parent cancellation remain attached throughout.

The private fixed material-check operation exercises this parent composition:
enter epoch, retain original custody guards, independently commit current time,
validate retained material, final guards, positive worker completion, return idle.
It is not a public authentication handler or arbitrary callback/key/Seal API.
Shutdown starts once from live idle, captures at most5 seconds, positively closes
and joins the same worker under that bound, then closes outer ownership/lock last.
Cancellation/uncertainty without positive shutdown retains original ownership and
requires process shutdown. No new cancellation cleanup lease is invented.

## Original root read-only identity observation

Before key/profile publication, the original root installer may retain the
existing identity registry/helper sources and perform the exact18 installed
`getent` queries, one child at a time, within one5-second sequence and existing
output/stderr/termination/join limits. Full inventory, protected identity/group
policy and complete libc observations must agree. Root real/effective/saved
credentials, groups and taint plus config/storage/native custody remain guarded;
there is no UID/GID switch or writer-owner impersonation. Only the independently
checked writer UID/private primary GID is returned to this same private owner.
Later guards revalidate retained sources without rerunning the whole sequence.

This narrowly amends the runtime non-root rule for this installer sequence only.
It does not authorize live root helpers, account creation, NSS edits, database
authentication changes or native fixture execution.

## Exclusive installer file mechanism

The same retained target holder supplies the selected key parent and profile
directory; both selected key leaf and fixed `bootstrap-v1.json` must be absent
before creation. No extra key filename, overwrite, rename, unlink, automatic
retry or repair path exists. Original root and retained storage checks bracket every
step; the complete config/identity/native/database guard brackets each bounded
file phase: exclusive nofollow create; establish independently observed writer UID and
private GID,0600/single-link/accepted ACL before bytes; full canonical write;
file fsync; single confirmed close; directory fsync; retained read-only reopen
and complete byte/hash/metadata/edge validation. Partial files are preserved.
Unconfirmed close retains original descriptors, sources and environment lock.

These private file operations supply no database registration, outer COMMIT or
profile-publication authority. The future fixed root producer must sequence key
durability, its own RegisterFresh, Begin, actual generation and four separately
reserved guarded Seals, Prepare, independent time confirmation, positive Commit,
then exact one-time profile publication. The existing staged SQL and file source
now support that composition, but that producer is not implemented in this batch.
A supplied boolean, detached hydrated state or parsed profile cannot substitute.

## Compatibility and remaining usable-product work

Native catalog acceptance remains null. The new sustained-owner and installer
publication entrypoints refuse at the compiled false activation gate before
acquisition; existing private qualification prefixes remain separately gated
and unregistered. Durable commands and public service activation remain refused.
Finite/installer lifetimes retain original bounds; private worker protocol5
rejects1–4 and requires a separately pinned reviewed worker artifact. Historical
protocol4 and earlier receipts/build manifests remain unchanged.

Indispensable functional work remains: the fixed original-root material/Seal/SQL
producer and committed profile caller, followed by durable API/command ownership
and listener/readiness composition. Mandatory correctness gates remain genuine
native source/cluster/catalog/worker joins, complete positive admitted CA/leaf
private-open/provision/restart evidence, and SDK/Console/browser acceptance.
No pure fixture, cross-build or the consumed ephemeral C0 demonstration proves
that durable workflow. Shared-host Conformance retirement uncertainty continues
to hold aggregate/publication workflows. No new major trust decision is adopted.
