# Connected durable IAM and Console source

This continuation of reviewed `be0693b24f1d8e021468182d5d6b0056d5711828`
implements the existing approved identity, policy, encryption-reservation, time,
audit and sustained-worker contracts. It changes no schema, public action set,
credential payload, cursor format or native acceptance. Commands remain disabled
by the compiled false activation gate before acquisition.

## Console/API workflow

The fixed IAM listener now reaches the original durable service owner rather than
an unavailable placeholder. GetUser, ListUsers, GetRole and ListRoles use current
account-locked SQL state, typed-open current signing material, original SigV4
verification and current user/role policy decisions. Temporary role credentials
use their SQL-null status discriminator, current immutable role identity, token
hash, generation and confirmed expiry; IAM credentials require Active status.
A same-name recreated user or role cannot inherit an earlier immutable binding.

The same path implements ListAccessKeys, GetUserPolicy, ListUserPolicies,
GetRolePolicy and ListRolePolicies. Original submitted trust/policy bytes are
retrieved only for authorized selected immutable targets while that same outer
transaction is held. A fixed batch of at most100 documents, each at most262144
bytes and at most32MiB total, avoids per-role ownership-RPC multiplication.
Raw policy documents are not added to startup hydration or a permission cache.
Existing parsing and saved trust-ID bindings independently verify retrieved text.

Lists retain cursor_contract1: existing account/action/immutable-target/filter
binding and M1 version1/HMAC wire, using the current purpose5 typed-open secret.
No new TTL, token body, generation field or caller-selected key is introduced.
Authorization reloads before cursor use. ListRoles may emit fewer than MaxItems
when its actual escaped XML would exceed the Console's one-MiB response budget;
it returns the ordinary marker after the last emitted role. Exact original
trust spelling is URL encoded once, without reconstituting parsed policy JSON.

Read results and admitted rejections require their original terminal audit COMMIT
before XML serialization. Public syntax/body-limit failures remain before SQL
admission and do not claim a committed database audit. No M1 Store authorizes a
durable request, and no fake result is installed in a running handler.

## Mutations and role sessions

The same held boundary implements the twelve existing IAM mutations: user/role
creation and deletion, access-key creation/status/deletion, inline user/role
policy put/delete, and trust-policy replacement. STS AssumeRole shares the fixed
mutation path with current immutable trust and policy decisions; role chaining
remains unsupported as in M1. Source-key deletion/deactivation does not revoke an
independently issued role session. Deleting its role removes session ciphertext
and live metadata atomically, while immutable lifetime history remains.

Before private allocation work, the child retains its own loaded current state,
checks history/live quotas, chooses bounded reusable live slots and an unused
immutable history slot, and reserves both worst-case audit records. The original
parent allocates above the durable floor and its own greatest attempted generation.
The child independently rejects registry/secret-ID/generation/context collisions
before a new signing secret is sealed. Failed private allocations retain process
sequence gaps; no abandoned proposal appears in a rejection audit or response.

The parent alone generates private material. Each new IAM/session signing envelope
uses one original independently committed reservation and confirmed time, one
shared private ticket and one actual guarded typed Seal. No plaintext signing
secret or token enters SQL/worker IPC. Only token hashes are stored. The child
requires its own same-proposal reservation, current actor metadata, fixed
ciphertext context and exact DML. PrepareMutation performs DML/full stored-state
reread while retaining the original outer transaction, without audit COMMIT.
The parent then confirms a new time pair; CommitMutation rechecks that exact
persisted watermark, actor and proposed-session expiry, retains the same event
IDs/descriptors with updated time/latency, and commits the audit pair and state.
Late time rejection rolls back the staged mutation and exposes no credential.
Immediately before Seal, the separately confirmed reservation remains consumed
but an expired actor or proposed session prevents private use. Reads, cursor use
and TLS likewise reconfirm applicable time-bound authority at their final boundary.
Unknown or unusable completion suppresses one-time secrets and forbids replay.

## Export and service ownership

The [fixed exporter](audit-export-source-v1.md) uses the already adopted fourth
connection and existing original service epoch. It copies bounded committed
records to an exclusively created owner-only file, confirms complete bytes and
file/directory flush/close, and only then checkpoints the exact retained prefix.
Stable event IDs support at-least-once copies. No history or partial file is
silently deleted and no retention/compaction policy is added.

Foreground start performs one positively joined export pass before listener
admission, then uses one fixed one-second maintenance cadence. The existing stop
mutex prevents new maintenance claims; each admitted claim captures its five-
second request bound before a later shutdown deadline. Busy means no operation
was admitted and the next ordinary tick may try. An admitted export failure is
terminal, never an automatic retry. The original worker, four connections, keys,
locks and fixed 64-check per-operation budget remain retained through one joined
shutdown. There is no new wrapper, supervisor or timeout-renewal framework.

Readiness source can answer positively only after genuine native activation,
original startup/material admission, initial export completion and final listener
admission. The activation gate is still false. No test has started this service or
established runtime readiness, actual durability, SDK/Console/browser behavior,
complete private material acceptance or any native ownership/cleanup condition.
The consumed C0 demonstration is not rerun. Aggregate/publication holds and all
historical evidence remain intact; only qualification may clear those gates.
