# Provider management 1.0

Use the [protocol](protocol.md), [message schema](v1.schema.json) and
[paired examples](examples.json) together. This design standard defines
discovery, observation and preview. It grants no deployment authority.
Products retain their own authentication, native tests and approval gates.

## Enroll a provider

Aervium authorizes the cloud principal and owns tenant identity, public
resource identifiers and change status. The provider owns local policy,
native configuration, recovery and admission to the requested scope. A
tenant guest gains no management rights through placement.

An operator enrolls a binding independently at both ends. Map an opaque
binding ID to one provider identity and version, caller identity, tenant,
region, namespace, resource kind, allowed operations and generation. Pin
the remote endpoint and trust roots outside the managed workloads. The
provider checks its own grant for each call. Reject overlapping grants and
ambiguous mappings. Keep management and recovery accessible without tenant
DNS, storage or cloud guests.

A local adapter follows the same typed behavior and checks without needing
a network listener. Keep standalone operation available during controller
loss. Preserve accepted state and report missing observations. Never switch
providers silently. Settle prior work and fence the old owner before explicit
adoption under a fresh generation. Uncertain release blocks transfer.
Removing a binding preserves the underlying resource.

## First qualification scenarios

| Scope | Expected preview | Required refusal and observation |
| --- | --- | --- |
| Private DNS, Nomvium and Aervium Route 53 | One non-apex A record in an existing isolated private zone. The bound name, address and TTL match the proposal. | Reject conflicting manual or DHCP ownership, stale generation, public zones, split views and implied reverse records. Independently verify unchanged DNS answers and publication state. |
| IPv4 edge, Arxwall and Aervium VPC | One allowed TCP flow between pre-bound endpoints on a commissioned segment. | Reject overlapping scopes, stale boot or topology, missing recovery and unsupported policy changes. Confirm that effective policy and forwarding behavior remain unchanged. |

Repeat with another tenant, after restart and during disconnection. Check
that a second tenant cannot discover, observe or preview the first binding.
These exercises do not qualify public hosting, full VPC behavior or writes.

## Pin or upgrade

Record one independently reviewed full Suite Standards commit ID, this
profile version and SHA-256 digests of all four files. For a local snapshot,
copy the four files unchanged into one directory and retain the source
repository's LICENSE with them. Verify every byte against the approved Git
objects, including the license. Keep project-specific decisions outside the
snapshot. On mismatch stop adoption and restore the prior reviewed reference
and files together. A protocol pin does not change other standards pins.
