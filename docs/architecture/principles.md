# Architecture and Engineering Principles

## North star

**Modern, fast, lightweight, BSD-native, API-compatible, composable.**

The project should feel like a well-designed Unix system: several understandable components connected by explicit contracts, not one framework that owns every concern.

## Architectural rules

### 1. AWS compatibility is a boundary, not an internal architecture

The public API preserves supported AWS request/response behavior. Internal resource state, controllers, networking, and storage can remain simpler and BSD-native.

### 2. Small binaries and narrow responsibilities

Prefer a small number of focused processes over a broad application framework. A component should have a crisp reason to exist, an explicit API/event contract, and a documented failure mode.

### 3. Shared capabilities are libraries/services only when truly shared

Do not create a generic framework prematurely. Start with explicit code at call sites; extract shared packages only when behavior is stable and genuinely duplicated.

### 4. Standard library and base OS first

Decision order:

1. FreeBSD/OpenBSD base facility.
2. Go standard library.
3. Small native/portable dependency with one clear job.
4. Larger native component only when it replaces significant custom complexity.
5. Linux guest VM only when no sane BSD-native option exists.

### 5. No Linuxulator architecture

Linux-required services run as normal bhyve Linux guests. They are labeled compatibility islands and cannot become silent dependencies of core BSD services.

### 6. Control plane does not bypass its own contracts

Service controllers may have internal interfaces, but user-facing tools—including the Web Console—must use the same supported public APIs. Administrative host operations use an explicit Admin API, not database writes or shell access hidden inside the UI.

### 7. State is intentional

Each service identifies:

- authoritative state;
- derived/cache state;
- durable vs ephemeral state;
- ownership/lease rules;
- idempotency key behavior;
- reconciliation behavior;
- recovery after partial failure.

### 8. Jobs are first-class

Long-running operations are durable jobs with IDs, ownership, retries, deadlines, audit history, and observable state. A request should not hold an HTTP connection open simply because infrastructure work takes time.

### 9. Failure domains are real

Region/AZ/storage/edge failure domains represent actual operational boundaries. Names cannot promise independence that the deployment does not have.

### 10. Security checks repeat at boundaries

Authentication and authorization are validated at ingress and enforced again where the protected action occurs. UI state is never trusted.

## Web Console principles

- Separate repository and release unit.
- Go server rendering.
- Semantic HTML5 first.
- Hand-authored CSS and a small internal component system.
- HTMX for progressive interactions and fragment updates.
- Minimal or zero handwritten JavaScript in normal workflows.
- No SPA framework or client-side state framework by default.
- Familiar AWS information architecture without visual imitation.
- No cloud access keys exposed to browser JavaScript.
- Stateless/horizontally scalable service where practical.
- Console deployment is one of the first real workloads on Aervium.

## Anti-patterns

- A giant “cloud daemon” containing all services.
- A generic plugin framework before real duplication exists.
- Direct UI-to-database writes.
- Using Kubernetes because it is familiar rather than because it is required.
- Treating jails as EC2 VMs to improve a marketing compatibility score.
- Adding a dependency that owns routing, persistence, auth, validation, UI state, and deployment together.
- Implementing broad AWS API surface without compatibility tests.
- Copying AWS durability/SLA claims rather than measuring our own.

## Application delivery and runtime scaling

[Future design #524](https://github.com/gonz0w/aervium-core/issues/524)
keeps delivery intent separate from resource control. A factory may associate
its application, environment, component and deployment revision with an
authorized account and resource binding. Treat these as external references.
Authorize by the authenticated principal, current account and resource
ownership. A matching name or label never grants access.

Core retains authoritative audit, request status and CloudWatch semantics.
Monitoring systems may correlate authorized observations with release
references. An incident or recommendation supplies no permission to mutate
infrastructure. A client proposing revised scaling limits must use a
qualified API within its grant. Reconcile unknown operation outcomes against
Core before retrying. Before execution the orchestrator must recheck
ownership, binding generation and the current scaling policy revision.
Even with the same owner, a changed limit invalidates the proposal. Refuse
or re-plan against fresh state without writing stale limits. If a qualified
operation cannot protect against a concurrent update, stop that change.
Preserve the documented semantics of each public operation.

Once admitted, Auto Scaling owns runtime capacity within accepted policy,
including while the factory or notification service is unavailable. For
example, a group allowed two to six instances may move from two to four
without a factory rollout. A request to raise the maximum is a separate
authorized change. Only the owning controller manages delegated children.
Do not add client-specific request fields or require a factory for recovery.
