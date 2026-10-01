# BSD Cloud Project Foundation

**Status:** Planning baseline  
**Baseline date:** 2026-10-01  
**Purpose:** Establish the engineering, documentation, testing, repository, and execution model before production code is written.

This package turns the initial BSD Cloud research into an executable program structure. It intentionally does **not** contain full PRDs or engineering designs for future services. Those documents are created just-in-time when a milestone begins, after a fresh research pass against the versions and deployed artifacts that exist at that time.

## Start in this order

1. Read `PROJECT_PLAN.md`.
2. Read `docs/architecture/principles.md` and `docs/architecture/baseline.md`.
3. Read `docs/roadmap/milestones.md` and `docs/roadmap/dependency-map.md`.
4. Read `docs/process/document-lifecycle.md` and `docs/testing/testing-strategy.md`.
5. Execute `docs/milestones/M0-repository-foundation.md` completely.
6. Only after M0 exit criteria are met, open Milestone M1 and perform its research refresh before writing the first product PRD/EDD/TDD.

## Repository model

The program is deliberately split into three repositories:

- **`bsdcloud-core`** — AWS-compatible control plane, controllers, BSD node agents, and platform services.
- **`bsdcloud-console`** — independent Go + HTML5 + CSS + HTMX customer/operator console that uses APIs only.
- **`bsdcloud-conformance`** — black-box compatibility and end-to-end test suite that treats AWS and BSD Cloud as external systems.

This separation is intentional. A broken or disabled console must not reduce API capability, and conformance testing must not accidentally reach into implementation internals.

## What this package contains

- Program charter and milestone roadmap.
- Service dependency order.
- Git/review/release standards.
- CI and native BSD testing strategy.
- Security and software-supply-chain baseline.
- PRD, EDD, TDD, ADR, research, spike, and release templates.
- Repository-ready scaffolds for all three initial repositories.
- A copy of the v0.2 research document under `reference/`.

## First principle

> Build the smallest coherent cloud that can host and operate its own customer console through the same AWS-compatible APIs exposed to users.
