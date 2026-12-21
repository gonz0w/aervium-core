# How Aervium handles an identity request

A client chooses an IAM or STS endpoint and signs a request. Core owns
identity state and authorization. The Console and Conformance exercise that
boundary independently. You can use the APIs without running a browser.

```text
Console or SDK client ────┐
                          ├── HTTPS ──► Core IAM and STS endpoints
Conformance probe ────────┘                     │
                                                ▼
                                  Identity, policy and audit
```

## From a request to a response

1. **Choose a service.** The [developer server](../../cmd/aervium-dev/)
   starts separate local HTTPS listeners for IAM and STS. For example,
   `GetCallerIdentity` goes to STS and `ListUsers` goes to IAM.
2. **Identify the caller.** Core checks the signed request against the
   selected service and credentials. A temporary session also binds the
   token and expiry. [The wire contract](../milestones/M1-compatibility-identity/operation-scope.md)
   defines supported fields and responses.
3. **Authorize the operation.** A caller can learn its own identity even
   when a policy denies listing users. Core evaluates the permissions for
   each request. The Console asks again before showing a row's details.
4. **Record the outcome.** The developer server writes audit events and
   returns an XML response. [The request and audit contract](../testing/developer-identity-probe.md#request-and-audit-contract)
   describes what happens when the write fails.

The [Console](../../console/README.md) renders permitted metadata. It cannot
read the identity store. [Conformance](../../conformance/README.md) compares
the public response with independently defined expectations. Its operator
tests separately check process behavior, diagnostics and cleanup.

## Where state lives

| Question | M1 developer server | M2 durable design |
| --- | --- | --- |
| Who owns state? | One process and one account | One writer over a PostgreSQL database |
| What happens on restart? | Fresh identity state and certificate trust | Reload the same identities, expiry times and trust after validation |
| Where does audit go? | Local process output | Commit audit with state and export bounded private copies |
| Can I run it? | [Local identity demo](../getting-started.md#run-the-local-identity-demo) | Activation remains disabled pending native verification |

The [durable design](../milestones/M2-bootstrap-control-plane/EDD.md)
separates ordinary restart from restore. Restoring an older snapshot could
revive access revoked after the backup. The design therefore replaces old
access before switching to the restored target.

## How this fits the platform

The [platform baseline](baseline.md) describes the intended FreeBSD control
plane and OpenBSD edge. Running the demo provisions no machines or networks.
The longer-term [self-hosting goal](self-hosting.md) is to deploy the Console
through the same APIs a customer uses.

[Engineering principles](principles.md) · [Architecture decisions](../adr/README.md) · [Source layout](../program/REPOSITORY_STRATEGY.md) · [Documentation](../README.md)
